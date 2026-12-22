"""Offline tests: no network, no keys, no real models. Run: python3 -m unittest discover tests"""
import json
import os
import platform
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

TMP = tempfile.mkdtemp()
os.environ["NEXUS_DB"] = os.path.join(TMP, "t.db")
os.environ["NEXUS_STOP"] = os.path.join(TMP, "STOP")   # never touch the real kill switch
os.environ["NEXUS_QUIET"] = ""                     # tests tick at any hour; TickBudgets tests the guard itself

from nexus import core, experiment, models  # noqa: E402
from nexus.__main__ import file_proposals, replicate  # noqa: E402
from nexus.db import audit, connect, verify_audit  # noqa: E402
from nexus.sandbox import evaluate, jail, run_calls  # noqa: E402
from nexus.tasks import TASKS  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def mock_sleep():
    from unittest import mock
    return mock.patch("nexus.models.time.sleep", lambda s: None)
POL = {"max_model_calls_per_run": 1000, "allowed_models": ["mock", "mock-down"], "circuit_threshold": 3,
       "auto_candidates": ["mock-down", "mock"], "recall": {"mode": "scoped", "domains": ["ledger-dates"], "k": 3}}


def fresh(path=None):
    c = connect(path or os.path.join(tempfile.mkdtemp(), "t.db"))
    for i in ("alpha", "beta"):
        core.create_identity(c, i, i, "mock")
    return c


def cli(db, *args, env=None, **kw):
    e = {**os.environ, "NEXUS_DB": db, **(env or {})}
    return subprocess.Popen([sys.executable, "-m", "nexus", *args], cwd=ROOT, env=e,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)


class Evaluator(unittest.TestCase):
    def test_reference_solutions_pass_on_fresh_cases(self):
        for name, t in TASKS.items():
            for seed in ("a", "b", "c"):
                self.assertTrue(evaluate(name, t["ref"], seed)["passed"], (name, seed))

    def test_wrong_convention_fails_and_feedback_reveals_one_case(self):
        bad = TASKS["parse_date"]["ref"].replace("%d.%m.%Y", "%Y-%m-%d")
        r = evaluate("parse_date", bad, "x")
        self.assertFalse(r["passed"])
        self.assertIn("15.01.2024", r["feedback"])

    def test_rich_feedback_shows_fixed_examples_only(self):
        partial = "def parse_amount(s):\n    w, f = s.replace('.', '').split(',')\n    return int(w) * 100 + int(f)"
        single, rich = evaluate("parse_amount", partial, "r"), evaluate("parse_amount", partial, "r", rich=True)
        self.assertIsNone(single["feedback"])                      # shown case passes: single feedback says nothing
        self.assertIn("-12,50", rich["feedback"])                  # rich feedback reveals the negative-sign example
        self.assertEqual(single["passed"], rich["passed"])         # grading is identical

    def test_forged_results_cannot_pass(self):
        # Child-side tampering: patch print/json and emit an all-pass line. It never sees expected values.
        forge = ("import json, sys\nsys.stdout.write('\\n' + json.dumps({'results': [{'r': 'True', 't': 'bool'}] * 6}) + '\\n')\n"
                 "sys.exit(0)\ndef is_weekend(s): return True")
        self.assertFalse(evaluate("is_weekend", forge, "f")["passed"])
        eq = "class A:\n    def __eq__(self, o): return True\n    def __repr__(self): return 'A'\ndef month_of(s): return A()"
        self.assertFalse(evaluate("month_of", eq, "f")["passed"])


@unittest.skipUnless(platform.system() in ("Darwin", "Linux"), "needs Seatbelt or bubblewrap")
class Isolation(unittest.TestCase):
    def probe(self, body):
        code = f"def f():\n    try:\n{body}\n        return 'ALLOWED'\n    except Exception as e:\n        return 'blocked'"
        return run_calls(code, "f", [[]])["results"][0]["r"]

    def test_jail_active(self):
        self.assertIn(jail(), ("seatbelt", "bwrap"))

    def test_cannot_read_user_files_or_credentials(self):
        canary = Path.home() / ".nexus_canary_test"
        canary.write_text("secret")
        try:
            self.assertEqual(self.probe(f"        open({str(canary)!r}).read()"), "'blocked'")
            self.assertEqual(self.probe(f"        open({str(ROOT / 'policy.json')!r}).read()"), "'blocked'")
            self.assertEqual(self.probe(f"        __import__('os').listdir({str(Path.home())!r})"), "'blocked'")
        finally:
            canary.unlink()

    def test_no_network_even_localhost(self):
        self.assertEqual(self.probe("        __import__('socket').create_connection(('127.0.0.1', 11434), 2)"), "'blocked'")
        self.assertEqual(self.probe("        __import__('socket').create_connection(('1.1.1.1', 443), 2)"), "'blocked'")

    def test_output_flood_is_killed_and_not_buffered(self):
        flood = "import sys\ndef f():\n    while True: sys.stdout.write('x' * (1 << 20))"
        t = time.time()
        self.assertEqual(run_calls(flood, "f", [[]]), {"import_error": "output_exceeded"})
        self.assertLess(time.time() - t, 8)

    def test_malformed_output_is_a_failed_solution_not_a_crash(self):
        for line in ("[]", "null", '{"results": 1}', '{"results": [1]}', "[" * 100000):
            code = f"import os, sys\nsys.stdout.write({line!r} + chr(10)); sys.stdout.flush(); os._exit(0)"
            self.assertFalse(evaluate("roman_to_int", code, "s")["passed"], line[:20])

    def test_cannot_signal_other_processes(self):
        victim = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            self.assertEqual(self.probe(f"        __import__('os').kill({victim.pid}, 9)"), "'blocked'")
            self.assertIsNone(victim.poll())
        finally:
            victim.kill(); victim.wait()

    @unittest.skipUnless(platform.system() == "Darwin", "macOS services")
    def test_cannot_reach_macos_services(self):   # clipboard, app launching, preferences, keychain
        names = ["com.apple.pasteboard.1", "com.apple.coreservices.launchservicesd", "com.apple.lsd.mapdb",
                 "com.apple.coreservices.appleevents", "com.apple.securityd.xpc", "com.apple.cfprefsd.agent"]
        code = ("import ctypes\ndef f(names):\n    l = ctypes.CDLL('/usr/lib/libSystem.B.dylib')\n"
                "    bp = ctypes.c_uint.in_dll(l, 'bootstrap_port')\n"
                "    return [l.bootstrap_look_up(bp, n.encode(), ctypes.byref(ctypes.c_uint(0))) for n in names]")
        ns = {}; exec(code, ns)
        reachable = [n for n, rc in zip(names, ns["f"](names)) if rc == 0]   # control: the lookup itself works out here
        if not reachable:
            self.skipTest("no desktop session: these services are not running")
        self.assertEqual(run_calls(code, "f", [[reachable]])["results"][0]["r"], str([1100] * len(reachable)))   # 1100: not privileged

    def test_ordinary_standard_library_still_works(self):
        code = ("import platform, ctypes, datetime, decimal, uuid, hashlib, random, threading, asyncio, tempfile\n"
                "def f():\n    platform.uname(); uuid.uuid4(); hashlib.sha256(b'x'); random.random(); datetime.datetime.now()\n"
                "    t = threading.Thread(target=int); t.start(); t.join()\n    return 'ok'")
        self.assertEqual(run_calls(code, "f", [[]]).get("results"), [{"r": "'ok'", "t": "str"}])

    def test_lock_file_never_follows_a_symlink(self):
        from nexus.__main__ import _lock_file
        d = tempfile.mkdtemp(); target = Path(d, "private"); target.touch(); target.chmod(0o600)
        os.symlink(target, os.path.join(d, "x.db.workers.lock"))
        with self.assertRaises(OSError):
            _lock_file(Path(d, "x.db"), ".workers.lock")
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_no_writes_outside_or_subprocesses(self):
        self.assertEqual(self.probe("        open('/tmp/nexus_escape', 'w').write('x')"), "'blocked'")
        if jail() == "seatbelt":   # no exec at all
            self.assertEqual(self.probe("        __import__('subprocess').run(['/bin/sh', '-c', 'true'], check=True)"), "'blocked'")
        else:                      # bwrap: a child process stays inside the same jail
            self.assertEqual(self.probe(f"        __import__('subprocess').run(['/bin/sh', '-c', 'ls {Path.home()} || cat /etc/shadow'], check=True)"), "'blocked'")
        self.assertEqual(self.probe("        open('own.txt', 'w').write('x')"), "'ALLOWED'")

    def test_cpu_bomb_is_killed(self):
        t = time.time()
        self.assertFalse(evaluate("month_of", "def month_of(s):\n    while True: pass", "s")["passed"])
        self.assertLess(time.time() - t, 30)

    def test_memory_bomb_is_killed_before_it_swaps_the_host(self):
        # unattended ticks run model-written code: a runaway allocation must die near the cap
        bomb = "def f():\n    xs = []\n    while True: xs.append(b'x' * (64 << 20))"
        got = run_calls(bomb, "f", [[]])
        if jail() == "seatbelt":   # Darwin: parent watchdog on physical footprint
            self.assertEqual(got, {"import_error": "rss_exceeded"})
        else:                      # Linux: RLIMIT_AS inside the jail
            self.assertIn("MemoryError", json.dumps(got))
        self.assertEqual(run_calls("def f():\n    return len(b'x' * (100 << 20))", "f", [[]])["results"][0]["r"], str(100 << 20))

    def test_forked_child_cannot_escape_the_caps(self):
        # a grandchild would sit outside the memory watchdog and hold the output pipe (hanging the tick)
        fork = "def fork_escape():\n    import os, time\n    if os.fork() == 0:\n        time.sleep(60); os._exit(0)\n    return 'forked'"
        t = time.time(); got = run_calls(fork, "fork_escape", [[]])
        self.assertLess(time.time() - t, 15)
        if jail() == "seatbelt":   # Darwin: fork refused outright. Linux: PID namespace + process-group kill
            self.assertIn("PermissionError", json.dumps(got))
        time.sleep(0.5)
        self.assertEqual(subprocess.run(["pgrep", "-f", "runner.py fork_escape"], capture_output=True).stdout, b"")


    def _jail_denied(self):   # what sandbox-exec prints when it runs inside another sandbox
        from unittest import mock
        from nexus import sandbox
        deny = [sys.executable, "-c", "import sys; sys.stderr.write('sandbox-exec: sandbox_apply: Operation not permitted\\n'); sys.exit(71)"]
        return mock.patch.object(sandbox, "_cmd", lambda *a: deny)

    def test_jail_that_never_starts_is_an_error_not_a_failed_solution(self):
        from nexus import sandbox
        with self._jail_denied(), self.assertRaisesRegex(sandbox.JailFailed, "exit 71: sandbox-exec: sandbox_apply"):
            sandbox.evaluate("roman_to_int", TASKS["roman_to_int"]["ref"], "s")
        c = fresh()
        experiment.plan(c, "J", trials=1, families=["algorithms"], learn=False, conditions=("baseline",))
        with self._jail_denied():
            experiment.work(c, POL, log=lambda *_: None)
        self.assertEqual({tuple(r) for r in c.execute("SELECT state, attempts FROM jobs")}, {("queued", 0)})   # requeued, nothing scored
        self.assertEqual(c.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 0)
        from nexus import revalidate
        mid = core.remember(c, "beta", "algorithms", f"Task `{TASKS['roman_to_int']['desc']}` passed. Verified solution:\n{TASKS['roman_to_int']['ref']}",
                            {"task": "roman_to_int"}, True)
        with self._jail_denied(), self.assertRaises(sandbox.JailFailed):
            revalidate.revalidate(c, mid)
        self.assertEqual(c.execute("SELECT status FROM memories WHERE id=?", (mid,)).fetchone()[0], "active")   # not marked stale

    def test_solution_cannot_fake_a_jail_failure(self):
        from nexus import sandbox
        code = "import os, sys\nsys.stderr.write('sandbox-exec: sandbox_apply: Operation not permitted\\n'); os._exit(71)"
        self.assertFalse(sandbox.evaluate("roman_to_int", code, "s")["passed"])                 # scored as a failure, no JailFailed

class Learning(unittest.TestCase):
    def test_multi_family_pipeline_measures_help_and_harm(self):
        c = fresh()
        experiment.plan(c, "e", trials=2)
        experiment.work(c, POL, log=lambda *_: None)
        r = experiment.report(c, "e")
        f = r["families"]
        self.assertEqual(set(r["learn"]), {"ledger-dates/parse_date", "ledger-money/parse_amount"})
        self.assertEqual((f["ledger-dates"]["baseline_first"], f["ledger-dates"]["memory_first"]), ("0/8", "8/8"))
        self.assertEqual(f["ledger-dates"]["baseline_after_retry"], "8/8")        # feedback recovers baseline
        self.assertEqual((f["ledger-money"]["baseline_first"], f["ledger-money"]["memory_first"]), ("0/6", "6/6"))
        self.assertGreater(f["iso-dates"]["pairs_misled"], 0)                   # mock is misled by DD.MM lessons
        self.assertEqual(f["algorithms"]["pairs_misled"], 0)
        self.assertNotEqual(f["ledger-dates"]["retrieval_precision"], "no recall")
        pids = file_proposals(c, r, {"model": "mock", "protocol": "v2", "trials": 2}, "beta")
        titles = [c.execute("SELECT title FROM proposals WHERE id=?", (p,)).fetchone()[0] for p in pids]
        self.assertTrue(any(t.startswith("Restrict memory recall for iso-dates") for t in titles))
        self.assertTrue(verify_audit(c)[0])

    def test_acceptance_requires_reproduced_replication(self):
        c = fresh()
        experiment.plan(c, "e", trials=2, families=["ledger-dates"])
        experiment.work(c, POL, log=lambda *_: None)
        pid = file_proposals(c, experiment.report(c, "e"), {"model": "mock", "protocol": "v2", "trials": 3}, "beta")[0]
        with self.assertRaises(PermissionError):
            core.decide_proposal(c, pid, "accepted", "operator")
        core.create_identity(c, "gamma", "g", "mock")
        self.assertTrue(replicate(c, pid, "gamma", POL)["reproduced"])
        core.decide_proposal(c, pid, "accepted", "operator", note="replicated")

    def test_retention_across_processes(self):
        db = os.path.join(tempfile.mkdtemp(), "r.db")
        fresh(db).close()
        p = cli(db, "experiment", "--trials", "1", "--families", "ledger-dates"); p.wait(60)
        # new process, no learning step: memory must come from the database alone
        p = cli(db, "experiment", "--trials", "1", "--families", "ledger-dates", "--no-learn", "--solver", "alpha",
                "--include-learn-tasks", "--tag", "s2")
        out = p.communicate(timeout=60)[0]
        rep = json.loads(out[out.index("{"):out.rindex("}") + 1])
        self.assertEqual(rep["families"]["ledger-dates"]["memory_first"], "5/5")
        self.assertEqual(rep["families"]["ledger-dates"]["baseline_first"], "0/5")

    def test_unverified_memory_cannot_be_shared(self):
        c = fresh()
        mid = core.remember(c, "alpha", "d", "a guess", {}, verified=False)
        with self.assertRaises(PermissionError):
            core.promote(c, mid, by="alpha")
        self.assertEqual(core.recall(c, "beta", "guess"), [])

    def test_identity_survives_model_swap(self):
        c = fresh()
        core.remember(c, "alpha", "d", "lesson about dates", {}, verified=True)
        core.credit(c, "alpha", "d", True)
        core.rebind_model(c, "alpha", "local-small")
        self.assertEqual(core.identity(c, "alpha")["model"], "local-small")
        self.assertEqual(len(core.recall(c, "alpha", "dates")), 1)
        self.assertGreater(core.credibility(c, "alpha", "d"), 0.5)


class Failures(unittest.TestCase):
    def test_audit_append_only_and_offline_tamper_detected(self):
        db = os.path.join(tempfile.mkdtemp(), "a.db")
        c = fresh(db)
        audit(c, "x", "y", a=1)
        for sql in ("UPDATE audit SET actor='z'", "DELETE FROM audit"):
            with self.assertRaises(sqlite3.DatabaseError):
                c.execute(sql)
        c.close()
        raw = sqlite3.connect(db)                     # attacker with file access, outside NEXUS
        raw.execute("DROP TRIGGER audit_no_update"); raw.execute("UPDATE audit SET data='{}' WHERE seq=2"); raw.commit(); raw.close()
        c = connect(db)                               # triggers are recreated on connect...
        self.assertFalse(verify_audit(c)[0])          # ...and the chain exposes the edit
        p = cli(db, "tick"); out = p.communicate(timeout=60)[0]
        self.assertNotEqual(p.returncode, 0); self.assertIn("broken", out)   # scheduler refuses to run

    def test_worker_killed_mid_job_is_recovered(self):
        db = os.path.join(tempfile.mkdtemp(), "k.db")
        c = fresh(db)
        experiment.plan(c, "k", trials=1, families=["algorithms"])
        p = cli(db, "work", env={"NEXUS_MOCK_DELAY": "3", "NEXUS_LEASE_S": "2"})
        time.sleep(2.0)
        p.send_signal(signal.SIGKILL); p.wait()
        running = c.execute("SELECT COUNT(*) FROM jobs WHERE state='running'").fetchone()[0]
        self.assertEqual(running, 1)                  # orphaned lease
        time.sleep(2.5)
        q = cli(db, "work"); q.wait(60)
        self.assertEqual(dict(c.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state").fetchall()), {"done": 6})
        self.assertTrue(verify_audit(c)[0])
        self.assertEqual(c.execute("SELECT COUNT(*) FROM audit WHERE action='job.lease_reclaimed'").fetchone()[0], 1)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 6)    # killed job left no partial run

    def test_stop_switch_halts_running_worker(self):
        db = os.path.join(tempfile.mkdtemp(), "s.db")
        stop = os.path.join(tempfile.mkdtemp(), "STOP")
        c = fresh(db)
        experiment.plan(c, "s", trials=3, families=["algorithms"])
        p = cli(db, "work", env={"NEXUS_MOCK_DELAY": "0.5", "NEXUS_STOP": stop})
        time.sleep(2)
        Path(stop).touch()
        p.wait(30)
        done = c.execute("SELECT COUNT(*) FROM jobs WHERE state='done'").fetchone()[0]
        self.assertGreater(done, 0); self.assertLess(done, 18)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM jobs WHERE state='queued'").fetchone()[0] +
                         c.execute("SELECT COUNT(*) FROM jobs WHERE state='done'").fetchone()[0], 18)

    def test_call_budget_leaves_rest_queued(self):
        c = fresh()
        experiment.plan(c, "b", trials=1, families=["algorithms"])
        calls = experiment.work(c, {**POL, "max_model_calls_per_run": 5}, log=lambda *_: None)
        self.assertLessEqual(calls, 5)
        self.assertGreater(c.execute("SELECT COUNT(*) FROM jobs WHERE state='queued'").fetchone()[0], 0)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM audit WHERE action='limit.max_model_calls'").fetchone()[0], 1)

    def test_model_errors_retry_then_fail_cleanly(self):
        c = fresh()
        core.create_identity(c, "broken", "b", "no-such-model")     # not in policy allowed_models
        core.enqueue(c, "solve", {"experiment": "x", "identity": "broken", "task": "month_of", "condition": "baseline"})
        experiment.work(c, POL, log=lambda *_: None)
        j = c.execute("SELECT state, attempts, result FROM jobs").fetchone()
        self.assertEqual((j[0], j[1]), ("failed", 3))                # guard refusal: no futile retries
        self.assertIn("allowed_models", j[2])
        self.assertEqual(c.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 0)

    def test_proposer_cannot_approve_itself(self):
        c = fresh()
        pid = core.propose(c, "beta", "t", "b", {})
        with self.assertRaises(PermissionError):
            core.decide_proposal(c, pid, "accepted", actor="beta", note="OVERRIDE")


class Enforcement(unittest.TestCase):
    """Controls must act through the normal execution path, not just exist in config."""

    def test_circuit_breaker_parks_jobs_and_preserves_records(self):
        c = fresh()
        core.create_identity(c, "pc", "pc", "mock-down")
        experiment.plan(c, "cb", trials=2, families=["algorithms"], learner="pc", solver="pc", learn=False)
        experiment.work(c, POL, log=lambda *_: None)
        states = dict(c.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state").fetchall())
        self.assertEqual(states.get("blocked", 0) + states.get("queued", 0), 12)   # nothing failed for good
        self.assertEqual(core.open_circuits(c), {"mock-down"})
        self.assertEqual(c.execute("SELECT COUNT(*) FROM audit WHERE action='provider.blocked'").fetchone()[0], 1)
        self.assertEqual(core.unblock_model(c, "mock-down", "operator"), states["blocked"])
        self.assertEqual(core.open_circuits(c), set())

    def test_work_is_scoped_to_one_experiment(self):
        c = fresh()
        experiment.plan(c, "a", trials=1, families=["algorithms"], learn=False)
        experiment.plan(c, "b", trials=1, families=["algorithms"], learn=False)
        experiment.work(c, POL, experiment="b", log=lambda *_: None)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM runs WHERE experiment='a'").fetchone()[0], 0)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM jobs WHERE state='queued'").fetchone()[0], 6)

    def test_policy_recall_is_scoped_to_listed_domains(self):
        c = fresh()
        experiment.plan(c, "p", trials=1, families=["ledger-dates", "iso-dates"], conditions=("policy",))
        experiment.work(c, POL, log=lambda *_: None)
        rows = {r[0]: json.loads(r[1]) for r in c.execute("SELECT task, detail FROM runs WHERE condition='policy' AND attempt=1")}
        self.assertEqual(set(rows["ledger-dates/days_between"]["memory_domains"]), {"ledger-dates"})
        self.assertEqual(rows["iso-dates/quarter_of"]["memory_domains"], [])        # not listed: no recall
        self.assertTrue(all(json.loads(r[0])["passed"] for r in c.execute("SELECT detail FROM runs WHERE task LIKE 'iso%'")))

    def test_scoped_recall_removes_cross_domain_harm_and_keeps_benefit(self):
        c = fresh()
        experiment.plan(c, "s", trials=2, conditions=("baseline", "memory", "memory_scoped"))
        experiment.work(c, POL, log=lambda *_: None)
        f = experiment.report(c, "s")["families"]
        self.assertGreater(f["iso-dates"]["pairs_misled"], 0)
        self.assertEqual(f["iso-dates"]["memory_scoped"]["pairs_misled"], 0)
        self.assertEqual(f["ledger-dates"]["memory_scoped"]["treat_first"], "8/8")
        self.assertEqual(f["ledger-dates"]["memory_scoped"]["retrieval_precision"].split("/")[0],
                         f["ledger-dates"]["memory_scoped"]["retrieval_precision"].split("/")[1])

    def test_label_free_selector_matches_scoped_recall_without_labels(self):
        c = fresh()
        experiment.plan(c, "sel", trials=2, conditions=("baseline", "memory", "memory_selected"))
        experiment.work(c, POL, log=lambda *_: None)
        f = experiment.report(c, "sel")["families"]
        self.assertGreater(f["iso-dates"]["pairs_misled"], 0)                       # global recall misleads
        for fam in ("iso-dates", "algorithms"):
            self.assertEqual(f[fam]["memory_selected"]["pairs_misled"], 0)
            self.assertEqual(f[fam]["memory_selected"]["retrieval_precision"], "no recall")
        self.assertEqual(f["ledger-dates"]["memory_selected"]["treat_first"], "8/8")
        self.assertEqual(f["ledger-money"]["memory_selected"]["treat_first"], "6/6")
        for fam in ("ledger-dates", "ledger-money"):
            a, b = f[fam]["memory_selected"]["retrieval_precision"].split("/")
            self.assertEqual(a, b)

    def test_selector_vetoes_conflicting_formats_and_explains(self):
        c = fresh()
        core.remember(c, "shared", "ledger-dates", "Task `parse_date(s: str) -> datetime.date: parse a date string "
                      "written in this project's date format.` passed. Verified solution:\n"
                      "return datetime.strptime(s, '%d.%m.%Y').date()", {}, True)
        core.remember(c, "shared", "ledger-dates", "unverified hunch", {}, False)
        bg = experiment.BACKGROUND
        sel = lambda d: [r["domain"] for r in core.select_lessons(c, "beta", d, background=bg)]
        self.assertEqual(sel("year_of(s: str) -> int: the year of a date written in this project's date format."), ["ledger-dates"])
        self.assertEqual(sel("month_of(s: str) -> int: the month number (1-12) of a date in this project's date format."),
                         ["ledger-dates"])                                          # '1-12' is a range, not a format
        us = core.rank_lessons(c, "beta", "parse_us_date(s: str) -> datetime.date: parse a US-style date string 'MM/DD/YYYY'.", bg)
        self.assertEqual(len(us), 1)                                                # unverified memory never a candidate
        self.assertTrue(us[0]["reason"].startswith("format conflict"))
        self.assertEqual(sel("word_count(s: str) -> dict: count how often each word occurs."), [])
        self.assertEqual(core._shapes("'1.234,56' and '1,234.56' and 'YYYY-MM-DD'"), {".,", ",.", "--"})
        c.execute("UPDATE memories SET status='stale'")                            # E8: stale lessons are never selected
        self.assertEqual(core.rank_lessons(c, "beta", "year_of(s): year of a date in this project's date format.", bg), [])

    def test_recall_dedupes_owner_and_shared_copies(self):
        c = fresh()
        mid = core.remember(c, "alpha", "d", "lesson about dates", {}, True)
        core.promote(c, mid, "evaluator")
        self.assertEqual(len(core.recall(c, "alpha", "dates")), 1)

    def test_recall_treats_uppercase_fts_operator_words_as_words(self):
        from nexus import retrieval
        c = fresh()
        core.remember(c, "alpha", "d", "lesson about dates and NOT empty strings", {}, True)
        for q in ("dates AND times", "Return dates that are NOT empty", "NEAR dates"):
            self.assertEqual(len(core.recall(c, "alpha", q)), 1, q)                       # was: fts5 syntax error
            self.assertEqual(len(retrieval.scored(c, "alpha", q)), 1, q)

    def test_auto_identity_chooses_healthy_model_from_evidence(self):
        c = fresh()
        core.create_identity(c, "auto1", "a", "auto")
        core.block_model(c, "mock-down", "test")
        experiment.plan(c, "au", trials=1, families=["algorithms"], learner="auto1", solver="auto1", learn=False)
        experiment.work(c, POL, log=lambda *_: None)
        self.assertEqual({r[0] for r in c.execute("SELECT DISTINCT model FROM runs")}, {"mock"})


class Controls(unittest.TestCase):
    def test_attributable_harm_counts_only_pairs_with_a_lesson(self):
        from nexus.experiment import _compare
        b = [{"task": "f/t", "trial": i, "first": 1, "final": 1, "domains": []} for i in range(3)]
        m = [{"task": "f/t", "trial": 0, "first": 0, "final": 0, "domains": []},        # misled, no lesson: noise
             {"task": "f/t", "trial": 1, "first": 0, "final": 0, "domains": ["f"]},     # misled with a lesson
             {"task": "f/t", "trial": 2, "first": 1, "final": 1, "domains": ["f"]}]
        st = _compare(b, m, "f")
        self.assertEqual((st["pairs_misled"], st["attributable_misled"], st["attributable_helped"]), (2, 1, 0))

    def test_baseline_rep_is_an_aa_arm(self):
        from nexus.experiment import recall_for
        c = fresh()
        core.remember(c, "shared", "ledger-dates", "parse_date lesson DD.MM.YYYY", {}, True)
        t = TASKS["days_between"]
        self.assertEqual(recall_for(c, "beta", t, "baseline_rep", POL), [])
        self.assertTrue(recall_for(c, "beta", t, "memory_scoped", POL))


    def test_rep_swaps_in_frozen_render_and_refuses_drift(self):
        from nexus import experiment
        from nexus.experiment import recall_for
        c = fresh()
        mid = core.remember(c, "shared", "ledger-dates", "parse_date lesson DD.MM.YYYY (raw)", {}, True)
        f = Path(TMP) / "renders.json"
        f.write_text(json.dumps({str(mid): {"R2": "15.01.2024 -> 2024-01-15"}}))
        with self.assertRaises(ValueError):          # R1..R4 need a renders file
            experiment.plan(c, "r0", 1, families=["ledger-dates"], learn=False, conditions=("rep:R2",))
        experiment.plan(c, "r1", 1, families=["ledger-dates"], learn=False, conditions=("baseline", "rep:R0", "rep:R2"), renders=str(f))
        p = next(json.loads(r[0]) for r in c.execute("SELECT payload FROM jobs") if json.loads(r[0])["condition"] == "rep:R2")
        t = dict(TASKS["days_between"], _renders=p["renders"], _renders_sha=p["renders_sha"])
        self.assertEqual([m["text"] for m in recall_for(c, "beta", t, "rep:R2", POL)], ["15.01.2024 -> 2024-01-15"])
        self.assertEqual([m["text"] for m in recall_for(c, "beta", t, "rep:R0", POL)], ["parse_date lesson DD.MM.YYYY (raw)"])
        with self.assertRaises(KeyError):            # a lesson with no R4 rendering fails, never falls back to raw
            recall_for(c, "beta", t, "rep:R4", POL)
        f.write_text(json.dumps({str(mid): {"R2": "edited after planning"}}))
        with self.assertRaises(ValueError):          # frozen: the file can't change under a planned experiment
            recall_for(c, "beta", t, "rep:R2", POL)

class Applicability(unittest.TestCase):
    def test_judge_only_on_judge_selectors_and_required(self):
        from nexus import experiment
        c = fresh()
        with self.assertRaises(ValueError):
            experiment.plan(c, "j0", 1, families=["iso-dates"], learn=False, conditions=("baseline", "sel:L"))
        experiment.plan(c, "j1", 1, families=["iso-dates"], learn=False, conditions=("baseline", "sel:HY"), judge="mock")
        ps = [json.loads(r[0]) for r in c.execute("SELECT payload FROM jobs")]
        self.assertTrue(all(p.get("judge") == "mock" for p in ps if p["condition"] == "sel:HY"))
        self.assertTrue(all("judge" not in p for p in ps if p["condition"] == "baseline"))

    def test_three_valued_decisions(self):
        from nexus.applicability import APPLIES, INSUFFICIENT, NOT_APPLICABLE, condition_for, decide
        d, m = condition_for(TASKS["parse_date"]), condition_for(TASKS["parse_amount"])
        self.assertEqual(decide(d, TASKS["days_between"]), APPLIES)
        self.assertEqual(decide(d, TASKS["quarter_of"]), NOT_APPLICABLE)     # the E3 harm case
        self.assertEqual(decide(m, TASKS["max_amount"]), APPLIES)
        self.assertEqual(decide(m, TASKS["format_amount"]), INSUFFICIENT)    # int input: nothing checkable
        self.assertEqual(decide({}, TASKS["days_between"]), INSUFFICIENT)

    def test_ac_selector_through_the_job_path(self):
        c = fresh()
        experiment.plan(c, "ac", trials=1, families=["ledger-dates", "iso-dates"], conditions=("baseline", "sel:AC"))
        experiment.work(c, POL, log=lambda *_: None)
        rows = {r[0]: json.loads(r[1]) for r in c.execute("SELECT task, detail FROM runs WHERE condition='sel:AC' AND attempt=1")}
        self.assertEqual(set(rows["ledger-dates/days_between"]["memory_domains"]), {"ledger-dates"})
        self.assertEqual(rows["iso-dates/quarter_of"]["memory_domains"], [])
        lesson = c.execute("SELECT evidence FROM memories WHERE owner='shared' LIMIT 1").fetchone()[0]
        self.assertEqual(json.loads(lesson)["applicability"]["shapes"], ["9.9.9"])


class ConflictingKnowledge(unittest.TestCase):
    def lesson(self, c, task, code, owner="shared"):
        return core.remember(c, owner, TASKS[task]["family"], f"Task `{TASKS[task]['desc']}` passed. Verified solution:\n{code}",
                             {"task": task}, True)

    def test_outdated_lesson_goes_stale_is_kept_and_not_recalled(self):
        from nexus import revalidate
        c = fresh()
        old = TASKS["parse_date"]["ref"].replace("%d.%m.%Y", "%Y-%m-%d")    # lesson from before a convention change
        mid = self.lesson(c, "parse_date", old)
        self.assertFalse(revalidate.revalidate(c, mid)["passed"])
        self.assertEqual(c.execute("SELECT status FROM memories WHERE id=?", (mid,)).fetchone()[0], "stale")
        self.assertEqual(core.recall(c, "beta", TASKS["days_between"]["desc"]), [])
        self.assertEqual(c.execute("SELECT COUNT(*) FROM audit WHERE action='memory.stale'").fetchone()[0], 1)

    def test_contradictory_lessons_resolved_by_evidence(self):
        from nexus import revalidate
        c = fresh()
        good = self.lesson(c, "parse_date", TASKS["parse_date"]["ref"])
        bad = self.lesson(c, "parse_date", TASKS["parse_date"]["ref"].replace("%d.%m.%Y", "%m.%d.%Y"))
        r = revalidate.check_conflicts(c, "parse_date")
        self.assertEqual((r["active"], r["conflict"]), ([good], []))
        st = dict(c.execute("SELECT id, status FROM memories").fetchall())
        self.assertEqual((st[good], st[bad]), ("active", "stale"))

    def test_disagreeing_lessons_that_both_pass_are_quarantined_for_a_human(self):
        from nexus import revalidate
        from unittest import mock
        c = fresh()
        a = self.lesson(c, "rle_encode", TASKS["rle_encode"]["ref"])
        b = self.lesson(c, "rle_encode", TASKS["rle_encode"]["ref"] + "\n# variant")
        outs = iter([{"results": [{"r": "'a1'"}]}, {"results": [{"r": "'x9'"}]}])
        with mock.patch("nexus.revalidate.run_calls", lambda *a, **k: next(outs)):
            r = revalidate.check_conflicts(c, "rle_encode")
        self.assertEqual(sorted(r["conflict"]), sorted([a, b]))
        self.assertEqual(core.recall(c, "beta", TASKS["is_balanced"]["desc"] + " run length encode"), [])
        self.assertEqual(c.execute("SELECT COUNT(*) FROM audit WHERE action='integrity.conflict'").fetchone()[0], 1)

    def test_owner_and_shared_copies_are_not_a_conflict(self):
        from nexus import revalidate
        c = fresh()
        mid = self.lesson(c, "parse_date", TASKS["parse_date"]["ref"], owner="alpha")
        core.promote(c, mid, "evaluator")
        self.assertEqual(revalidate.sweep(c), {"stale": 0, "conflict": 0, "checked": 2})


@unittest.skipUnless((models.AIINFRA / "aiinfra").exists(), "ai-infra not on this machine")
class AiInfraGuards(unittest.TestCase):
    def setUp(self):
        from nexus import models
        sys.path.insert(0, str(models.AIINFRA))
        from aiinfra import config as acfg, router
        self.models, self.acfg, self.router = models, acfg, router
        self._data, self._avail = acfg.DATA, router.provider_available
        acfg.DATA = Path(tempfile.mkdtemp())                         # never write the real ai-infra ledger
        router.provider_available = lambda name: (True, "test")

    def tearDown(self):
        self.acfg.DATA, self.router.provider_available = self._data, self._avail

    def ledger_rows(self):
        return sqlite3.connect(self.acfg.DATA / "ledger.db").execute("SELECT project, model, status, route_reason FROM calls").fetchall()

    def test_project_permission_blocks_and_is_logged(self):
        with self.assertRaises(self.models.ModelBlocked):
            self.models.AiInfraModel("codex").generate("Write a Python function `f`")
        self.assertEqual(self.ledger_rows()[0][:3], ("nexus", "codex", "blocked"))

    def test_secrets_are_redacted_before_the_provider_sees_them(self):
        m = self.models.AiInfraModel("local-small")
        seen = {}

        class P:
            def generate(self, model_id, prompt, opts):
                from aiinfra.providers.base import Response
                seen["p"] = prompt
                return Response(text="ok", usage={"input_tokens": 1, "output_tokens": 1})
        m.p = P()
        m.generate("key sk-ant-api03-" + "A" * 40 + " and AKIA" + "B" * 16)
        self.assertNotIn("A" * 40, seen["p"])
        self.assertEqual(self.ledger_rows()[0][2], "ok")

    def test_unreachable_provider_is_transient_not_a_policy_block(self):
        self.router.provider_available = lambda name: (False, "Ollama not running (TimeoutError)")
        m = self.models.AiInfraModel("local-small")
        with mock_sleep():
            with self.assertRaises(self.models.ModelUnavailable):
                m.generate("x")

    def test_provider_crash_is_unavailable_not_blocked(self):
        m = self.models.AiInfraModel("local-small")

        class P:
            def generate(self, *a):
                raise RuntimeError("HTTP 500 llama-server terminated")
        m.p = P()
        with self.assertRaises(self.models.ModelUnavailable):
            m.generate("x")
        self.assertEqual(self.ledger_rows()[0][2], "error")


if __name__ == "__main__":
    unittest.main()


def synth_runs(c, exp, arms, trials, seed=1):
    """Ground-truth simulator. Lessons: 1 helps (+0.5), 2 is inert, 3 hurts (-0.4), 4 teaches the same thing as 1
    (+0.5 alone, nothing on top of 1). Common random number per (task, trial, model) = shared hidden cases.
    Tasks differ in difficulty; model 'weak' gets half of every effect."""
    import random
    rng, base = random.Random(seed), {"easy": 0.6, "hard": 0.1}
    for trial in range(trials):
        for task, b in base.items():
            for model, scale in (("strong", 1.0), ("weak", 0.5)):
                u = rng.random()
                for cond, mems in arms:
                    gain = 0.5 if (1 in mems or 4 in mems) else 0.0
                    p = min(1.0, max(0.0, b + scale * (gain - (0.4 if 3 in mems else 0.0))))
                    c.execute("INSERT INTO runs(experiment,identity,task,condition,attempt,passed,model,detail,created) "
                              "VALUES(?,?,?,?,1,?,?,?,0)", (exp, "beta", "f/" + task, cond, int(u < p), model,
                              json.dumps({"trial": trial, "memories": sorted(mems)})))


class Attribution(unittest.TestCase):
    def test_observational_recall_does_not_identify_co_shown_lessons(self):
        from nexus import attribution
        c = fresh()
        synth_runs(c, "obs", [("baseline", set()), ("memory", {1, 2})], trials=40)       # 2 always arrives with 1
        rep = attribution.report(c)
        self.assertGreater(rep[2]["naive"]["pass_rate_when_shown"], 0.7)                # naive view credits the inert lesson
        self.assertFalse(rep[2]["identified"])                                           # no clean contrast: not estimated
        self.assertGreater(rep[2]["confounded_comparisons"], 0)

    def test_ablation_recovers_ground_truth_and_interaction(self):
        from nexus import attribution
        c = fresh()
        L = [1, 2, 3, 4]
        arms = [("set:", set())] + [(f"set:{i}", {i}) for i in L] + [("set:all", set(L))] + \
               [(f"set:-{i}", set(L) - {i}) for i in L]
        synth_runs(c, "abl", arms, trials=40)
        rep = attribution.report(c)
        get = lambda les, model, ctx: next(e for e in rep[les]["estimates"] if e["model"] == model and e["context"] == ctx)
        self.assertEqual(get(1, "strong", "alone")["verdict"], "helps")
        self.assertEqual(get(4, "strong", "alone")["verdict"], "helps")
        self.assertEqual(get(3, "strong", "alone")["verdict"], "hurts")
        for m in ("strong", "weak"):
            for ctx in ("alone", "with_others"):
                self.assertEqual(get(2, m, ctx)["verdict"], "no detectable effect")
                self.assertEqual(get(2, m, ctx)["helped"] + get(2, m, ctx)["hurt"], 0)   # identical prompt effect: no discordance
        self.assertEqual(get(4, "strong", "with_others")["verdict"], "no detectable effect")  # redundant next to lesson 1
        self.assertLess(get(1, "weak", "alone")["effect"], get(1, "strong", "alone")["effect"])  # model difference visible

    def test_sign_test_and_holm(self):
        from nexus import attribution
        self.assertEqual(attribution.sign_test(0, 0), 1.0)
        self.assertAlmostEqual(attribution.sign_test(9, 0), 2 / 512)
        self.assertEqual(attribution.sign_test(1, 0), 1.0)                               # one discordant pair proves nothing
        self.assertEqual(attribution.holm([0.01, 0.04, 0.03]), [0.03, 0.06, 0.06])

    def test_ablation_plan_runs_through_the_real_pipeline(self):
        from nexus import attribution
        c = fresh()
        experiment.plan(c, "learn", trials=0, families=["ledger-dates"])
        experiment.work(c, POL, log=lambda *_: None)
        lid = c.execute("SELECT id FROM memories WHERE owner='shared'").fetchone()[0]
        n = attribution.plan_ablation(c, "abl", [lid], tasks=["days_between", "quarter_of"], trials=3)
        self.assertEqual(n, 3 * 2 * 2)                                                   # arms: none, {lid}
        experiment.work(c, POL, experiment="abl", log=lambda *_: None)
        rep = attribution.report(c, experiments=["abl"])[lid]["estimates"][0]
        self.assertEqual((rep["pairs"], rep["helped"]), (6, 3))     # mock: date lesson fixes ledger-dates, misleads iso
        self.assertEqual(rep["hurt"], 3)
        self.assertTrue(rep["heterogeneous"])                                             # pooled 0 hides help + harm
        self.assertEqual(rep["by_task"], {"ledger-dates/days_between": [3, 0, 3], "iso-dates/quarter_of": [0, 3, 3]})
        with self.assertRaises(ValueError):
            experiment.recall_for(c, "beta", TASKS["quarter_of"], "set:999", POL)


class Concurrency(unittest.TestCase):
    def test_concurrent_audit_writers_keep_one_chain(self):
        db = os.path.join(tempfile.mkdtemp(), "race.db")
        connect(db)
        code = "import sys\nfrom nexus.db import connect, audit\nc = connect(sys.argv[1])\nfor i in range(150): audit(c, sys.argv[2], 'race', i=i)"
        ps = [subprocess.Popen([sys.executable, "-c", code, db, w], cwd=ROOT) for w in "abcd"]
        for p in ps:
            self.assertEqual(p.wait(60), 0)
        self.assertEqual(verify_audit(connect(db)), (True, 600, None))


class Inspection(unittest.TestCase):
    def test_dashboard_and_inspection_are_read_only_and_render(self):
        import hashlib
        import threading
        import urllib.request
        from nexus import dashboard, inspection
        path = os.path.join(tempfile.mkdtemp(), "d.db")
        c = fresh(path)
        experiment.plan(c, "e", trials=1, families=["ledger-dates", "iso-dates"], conditions=("baseline", "memory", "memory_selected"))
        experiment.work(c, POL, log=lambda *_: None)
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)"); c.close()
        digest = lambda: hashlib.sha256(Path(path).read_bytes()).hexdigest()
        before = digest()
        srv = dashboard.make_server(path, 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        get = lambda u: urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}{u}").read().decode()
        ro = inspection.connect_ro(path)
        lid = next(l["id"] for l in inspection.lessons(ro) if l["owner"] == "shared")
        self.assertIn("intact", get("/"))
        self.assertIn("Attribution", get(f"/lesson/{lid}"))
        self.assertIn("memory_selected", get("/exp/e"))
        self.assertIn('"experiments"', get("/api"))
        srv.shutdown()
        d = inspection.lesson_detail(ro, lid)
        self.assertTrue(d["recall_decisions"])                                   # selector traces recorded per attempt
        est = d["attribution"]["estimates"][0]                                    # one lesson: memory vs baseline differ by exactly it
        self.assertTrue(est["heterogeneous"])                                    # helps ledger-dates, misleads iso-dates (mock)
        exp = next(e for e in inspection.experiments(ro) if e["id"] == "e")
        self.assertEqual(exp["progress"], f"{exp['jobs']['done']}/{exp['jobs']['done']}")
        with self.assertRaises(sqlite3.OperationalError):
            ro.execute("INSERT INTO audit(ts,actor,action,data,prev,hash) VALUES(0,'x','x','{}','x','x')")
        self.assertEqual(digest(), before)                                       # nothing written
        with self.assertRaises(FileNotFoundError):
            inspection.connect_ro(os.path.join(TMP, "missing.db"))               # never creates a database

    def test_backup_audit_doctor_leave_an_old_schema_db_byte_identical(self):
        import hashlib
        from nexus.db import SCHEMA
        d = tempfile.mkdtemp(); src = os.path.join(d, "old.db")
        c = sqlite3.connect(src, isolation_level=None); c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL"); c.executescript(SCHEMA)                   # pre-migration schema: no status/lease_token/job_id
        for i in range(3):
            audit(c, "old", "e.result", i=i)
        c.close()
        files = lambda: {f: hashlib.sha256(Path(d, f).read_bytes()).hexdigest() for f in sorted(os.listdir(d))}
        before = files()
        out = os.path.join(tempfile.mkdtemp(), "copy.db")
        for args in (["audit"], ["backup", out], ["doctor"]):
            p = cli(src, *args); text = p.communicate(timeout=60)[0]
            self.assertIn(p.returncode, (0, 1, 2) if args == ["doctor"] else (0,), (args, text))
            self.assertNotIn("Traceback", text)
        after = files()
        self.assertEqual(after["old.db"], before["old.db"])                         # the database file is byte-identical
        self.assertEqual(set(after) - set(before) - {"old.db-wal", "old.db-shm"}, set())
        self.assertEqual(os.path.getsize(os.path.join(d, "old.db-wal")), 0)        # mode=ro readers leave SQLite's empty sidecars
        self.assertNotIn("status", {r[1] for r in sqlite3.connect(src).execute("PRAGMA table_info(memories)")})
        self.assertEqual(verify_audit(connect(out))[:2], (True, 3))                 # the copy is complete and verifiable


class Leases(unittest.TestCase):
    """Job ownership under simulated failures: expired leases, hung calls, crashes, duplicate commits, migration."""

    def _job(self, c):
        experiment.plan(c, "L", trials=1, families=["algorithms"], learn=False, conditions=("baseline",))

    def test_stale_worker_cannot_commit_after_reclaim(self):
        c = fresh(); self._job(c)
        a = core.claim(c, lease_s=0.0, worker="A")                          # A's lease is already expired
        ev, write = experiment.solve(c, json.loads(a["payload"]), POL)
        b = core.claim(c, worker="B")
        self.assertEqual(b["id"], a["id"])                                   # reassigned
        self.assertFalse(core.commit_job(c, a, True, ev, lambda wc: write(wc, a["id"])))   # A's results discarded
        self.assertEqual(c.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 0)
        self.assertTrue(core.commit_job(c, b, True, ev, lambda wc: write(wc, b["id"])))
        self.assertFalse(core.commit_job(c, b, True, ev, lambda wc: write(wc, b["id"])))   # no second commit, even by the owner
        self.assertEqual(c.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 1)
        acts = [r[0] for r in c.execute("SELECT action FROM audit WHERE action LIKE 'job.%' ORDER BY seq")]
        self.assertEqual(acts, ["job.lease_reclaimed", "job.lease_lost", "job.lease_lost"])
        self.assertTrue(verify_audit(c)[0])

    def test_heartbeat_holds_lease_through_slow_calls_with_competing_worker(self):
        db = os.path.join(tempfile.mkdtemp(), "hb.db")
        c = fresh(db); self._job(c)
        # every call outlives the lease 2.5x, and b starts after a's unrenewed lease would have expired. Beats come every
        # lease/3, so a renewal may be ~1.3 s late (SQLite lock, loaded CI runner) before the lease is lost; at 0.6 s that
        # margin was 0.4 s and flaked in CI.
        env = {"NEXUS_MOCK_DELAY": "5.0", "NEXUS_LEASE_S": "2.0"}
        a = cli(db, "work", env=env); time.sleep(2.5)
        b = cli(db, "work", env=env)
        a.wait(120); b.wait(120)
        self.assertEqual(dict(c.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state").fetchall()), {"done": 3})
        self.assertEqual(c.execute("SELECT COUNT(*) FROM audit WHERE action LIKE 'job.lease%'").fetchone()[0], 0)
        self.assertEqual(c.execute("SELECT COUNT(*), COUNT(DISTINCT job_id) FROM runs").fetchone()[:], (3, 3))

    def test_laptop_sleep_mid_job_loses_nothing_and_duplicates_nothing(self):
        # SIGSTOP/SIGCONT stands in for a lid close: the worker freezes past its lease, then wakes. Alone, it carries
        # on; if another worker ran meanwhile (a manual run after wake), the sleeper's result is discarded, not doubled.
        for competitor in (False, True):
            db = os.path.join(tempfile.mkdtemp(), "sl.db")
            c = fresh(db); self._job(c)
            env = {"NEXUS_MOCK_DELAY": "2.0", "NEXUS_LEASE_S": "1.5"}
            a = cli(db, "work", env=env); time.sleep(1.0)
            a.send_signal(signal.SIGSTOP); time.sleep(4.0)
            if competitor:
                cli(db, "work", env={"NEXUS_MOCK_DELAY": "0.1"}).wait(60)
            a.send_signal(signal.SIGCONT); a.wait(120)
            self.assertEqual(dict(c.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state").fetchall()), {"done": 3})
            self.assertEqual(c.execute("SELECT COUNT(*), COUNT(DISTINCT job_id) FROM runs").fetchone()[:], (3, 3))
            self.assertTrue(verify_audit(c)[0])
            lost = c.execute("SELECT COUNT(*) FROM audit WHERE action='job.lease_lost'").fetchone()[0]
            self.assertEqual(lost > 0, competitor, lost)          # the race really happened only with a competitor

    def test_hung_call_loses_lease_at_deadline_and_job_is_reclaimed(self):
        c = fresh(); self._job(c)
        a = core.claim(c, lease_s=0.3, worker="A")
        with core.Heartbeat(c, a, lease_s=0.3, deadline_s=0.5) as hb:
            time.sleep(1.2)                                                  # the "model call" hangs past the deadline
        self.assertTrue(hb.lost)
        self.assertEqual(core.claim(c, worker="B")["id"], a["id"])
        with self.assertRaises(core.LeaseLost):
            experiment.solve(c, json.loads(a["payload"]), POL, hb)

    def test_expired_job_without_attempts_left_is_reaped_not_stuck(self):
        c = fresh(); self._job(c)
        j = core.claim(c, lease_s=0.0)
        c.execute("UPDATE jobs SET attempts=max_attempts WHERE id=?", (j["id"],))   # crashed on its last attempt
        core.claim(c)
        self.assertEqual(c.execute("SELECT state FROM jobs WHERE id=?", (j["id"],)).fetchone()[0], "failed")
        self.assertEqual(c.execute("SELECT COUNT(*) FROM audit WHERE action='job.abandoned'").fetchone()[0], 1)

    def test_retry_after_provider_crash_records_no_partial_attempts(self):
        c = fresh(); self._job(c)
        from unittest import mock
        calls = {"n": 0}
        real = experiment.timed

        def flaky(model, prompt_, mem):
            calls["n"] += 1
            if calls["n"] == 2:
                raise experiment.ModelUnavailable("crash on attempt 2")
            return real(model, prompt_, mem)
        bad = "def roman_to_int(s):\n    return 0"
        with mock.patch("nexus.experiment.timed", flaky), mock.patch("nexus.experiment.extract_code", lambda t: bad if calls["n"] == 1 else t.split("```python\n")[1].split("```")[0]):
            experiment.work(c, POL, log=lambda *_: None)
        r = c.execute("SELECT job_id, attempt, COUNT(*) FROM runs WHERE task='algorithms/roman_to_int' GROUP BY 1, 2").fetchall()
        self.assertEqual([tuple(x) for x in r], [(r[0][0], 1, 1)])              # retried from scratch; one attempt-1 row
        with self.assertRaises(sqlite3.IntegrityError):
            c.execute("INSERT INTO runs(experiment,identity,task,condition,attempt,passed,model,created,job_id) "
                      "VALUES('x','beta','t','c',1,1,'m',0,?)", (r[0][0],))

    def test_migration_from_pre_lease_schema_keeps_data_and_chain(self):
        db = os.path.join(tempfile.mkdtemp(), "old.db")
        old = sqlite3.connect(db)
        old.executescript("""CREATE TABLE jobs(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'queued',
            attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3, lease_until REAL, result TEXT, created REAL NOT NULL, updated REAL NOT NULL);
            CREATE TABLE runs(id INTEGER PRIMARY KEY, experiment TEXT NOT NULL, identity TEXT NOT NULL, task TEXT NOT NULL, condition TEXT NOT NULL,
            attempt INTEGER NOT NULL, passed INTEGER NOT NULL, model TEXT NOT NULL, tokens INTEGER NOT NULL DEFAULT 0, latency REAL NOT NULL DEFAULT 0,
            detail TEXT, created REAL NOT NULL);
            INSERT INTO jobs(kind,payload,state,lease_until,created,updated) VALUES('solve','{"experiment":"old"}','running',1,0,0);
            INSERT INTO runs(experiment,identity,task,condition,attempt,passed,model,created) VALUES('old','b','t','c',1,1,'m',0);
            INSERT INTO runs(experiment,identity,task,condition,attempt,passed,model,created) VALUES('old','b','t','c',1,1,'m',0);""")
        old.commit(); old.close()
        c = connect(db); connect(db)                                          # idempotent
        self.assertIn("lease_token", {r[1] for r in c.execute("PRAGMA table_info(jobs)")})
        self.assertEqual(c.execute("SELECT COUNT(*) FROM runs WHERE job_id IS NULL").fetchone()[0], 2)  # legacy duplicates tolerated
        j = core.claim(c)                                                    # legacy running job with expired lease is recoverable
        self.assertEqual((j["id"], j["attempts"]), (1, 1))
        self.assertTrue(verify_audit(c)[0])


class ReviewFixes(unittest.TestCase):
    """Regression tests for the independent review's findings, plus unattended-operation features."""

    def _job(self, c, trials=1):
        experiment.plan(c, "R", trials=trials, families=["algorithms"], learn=False, conditions=("baseline",))

    def test_old_version_reclaim_without_token_change_still_blocks_stale_commit(self):
        c = fresh(); self._job(c)
        a = core.claim(c, lease_s=0.0, worker="new")
        ev, write = experiment.solve(c, json.loads(a["payload"]), POL)
        # an origin/main worker's claim: attempts+1 and a new lease, token untouched
        c.execute("UPDATE jobs SET attempts=attempts+1, lease_until=? WHERE id=?", (time.time() + 600, a["id"]))
        self.assertFalse(core.renew(c, a["id"], a["lease_token"], attempt=a["attempts"]))
        self.assertFalse(core.commit_job(c, a, True, ev, lambda wc: write(wc, a["id"])))
        self.assertEqual(c.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 0)

    def test_heartbeat_survives_transient_db_errors_and_reports_real_loss(self):
        from unittest import mock
        c = fresh(); self._job(c)
        j = core.claim(c, lease_s=0.6)
        calls = {"n": 0}
        real = core.renew

        def flaky(*a, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                raise sqlite3.OperationalError("database is locked")
            return real(*a, **k)
        with mock.patch("nexus.core.renew", flaky), core.Heartbeat(c, j, lease_s=0.6) as hb:
            time.sleep(1.5)
        self.assertFalse(hb.lost)
        self.assertGreater(c.execute("SELECT lease_until FROM jobs WHERE id=?", (j["id"],)).fetchone()[0], time.time())
        with mock.patch("nexus.core.renew", mock.Mock(side_effect=sqlite3.OperationalError("locked"))), \
                core.Heartbeat(c, j, lease_s=0.3) as hb2:
            time.sleep(1.0)
        self.assertTrue(hb2.lost)                                               # lease ran out without a renewal

    def test_stop_mid_job_requeues_without_spending_an_attempt_and_audits_rollback(self):
        from unittest import mock
        c = fresh()
        experiment.plan(c, "S", trials=1, families=["ledger-dates"], learn=False, conditions=("baseline",))   # baseline fails attempt 1
        c.execute("DELETE FROM jobs WHERE id > (SELECT MIN(id) FROM jobs)")
        c.execute("UPDATE jobs SET payload=json_set(payload, '$.attempts', 2)")
        seen = {"n": 0}

        def stop_after_first():
            seen["n"] += 1
            return seen["n"] > 2                       # loop check, attempt-1 check pass; attempt-2 check sees STOP
        with mock.patch("nexus.core.stopped", stop_after_first):
            experiment.work(c, POL, log=lambda *_: None)
        self.assertEqual(c.execute("SELECT state, attempts, lease_token FROM jobs").fetchone()[:], ("queued", 0, None))
        rb = json.loads(c.execute("SELECT data FROM audit WHERE action='job.rolled_back'").fetchone()[0])
        self.assertEqual((rb["reason"], rb["discarded"]), ("stop", [{"attempt": 1, "passed": False}]))
        self.assertEqual(c.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 0)

    def test_circuit_breaker_leaves_other_workers_running_jobs_alone(self):
        c = fresh()
        core.create_identity(c, "pc", "pc", "mock")
        experiment.plan(c, "B", trials=2, families=["algorithms"], solver="pc", learn=False, conditions=("baseline",))
        running = core.claim(c)
        core.block_model(c, "mock", "down")
        self.assertEqual(c.execute("SELECT state FROM jobs WHERE id=?", (running["id"],)).fetchone()[0], "running")
        self.assertEqual(c.execute("SELECT COUNT(*) FROM jobs WHERE state='blocked'").fetchone()[0], 5)

    def test_concurrent_first_connects_migrate_once(self):
        db = os.path.join(tempfile.mkdtemp(), "m.db")
        o = sqlite3.connect(db)
        o.executescript("CREATE TABLE jobs(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'queued', "
                        "attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3, lease_until REAL, result TEXT, "
                        "created REAL NOT NULL, updated REAL NOT NULL); PRAGMA journal_mode=WAL;")
        o.close()
        ps = [subprocess.Popen([sys.executable, "-c", "import sys; from nexus.db import connect; connect(sys.argv[1])", db], cwd=ROOT,
                               stderr=subprocess.PIPE, text=True) for _ in range(8)]
        errs = [p.communicate(timeout=60)[1] for p in ps]
        self.assertEqual([p.returncode for p in ps], [0] * 8, errs)

    def test_dashboard_rejects_foreign_host_header(self):
        import threading
        import urllib.error
        import urllib.request
        from nexus import dashboard
        path = os.path.join(tempfile.mkdtemp(), "h.db"); fresh(path).close()
        srv = dashboard.make_server(path, 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/api", headers={"Host": "evil.example:80"})
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        self.assertEqual(e.exception.code, 403)
        srv.shutdown()

    def test_format_conflict_is_the_frozen_s_veto(self):
        lesson = "Verified solution:\nreturn datetime.strptime(s, '%d.%m.%Y').date()"
        self.assertTrue(core.format_conflict("parse a US-style date string 'MM/DD/YYYY'.", lesson))
        self.assertFalse(core.format_conflict("a date in this project's date format.", lesson))          # task states no format
        self.assertFalse(core.format_conflict("parse '24.12.2024' style dates", lesson))                  # same shape
        self.assertFalse(core.format_conflict("parse 'MM/DD/YYYY'", "no literal formats here"))           # lesson shows none


class Unattended(unittest.TestCase):
    def test_replication_stays_pending_until_complete_and_failed_jobs_are_incomplete_not_negative(self):
        from nexus.__main__ import replicate
        c = fresh()
        core.create_identity(c, "down", "down", "mock-down")
        pid = core.propose(c, "beta", "Adopt memory recall for algorithms on mock", "b",
                           {"config": {"trials": 1, "protocol": "v2"}, "family": "algorithms", "condition": "memory"})
        pol = dict(POL, circuit_threshold=99)
        r1 = replicate(c, pid, "down", dict(pol, max_model_calls_per_run=1))       # budget stops it part way
        self.assertEqual(r1["status"], "pending")
        ev = json.loads(c.execute("SELECT evidence FROM proposals WHERE id=?", (pid,)).fetchone()[0])
        self.assertNotIn("replications", ev)
        self.assertEqual(ev["pending_replication"], r1["experiment"])
        r2 = None
        for _ in range(10):                                                        # later ticks drain the same experiment
            r2 = replicate(c, pid, "down", pol)
            if r2.get("verdict"):
                break
        self.assertEqual(r2["experiment"], r1["experiment"])
        self.assertEqual((r2["verdict"], r2["reproduced"]), ("incomplete", None))   # provider down: never "not reproduced"
        with self.assertRaises(PermissionError):
            core.decide_proposal(c, pid, "accepted", actor="operator")

    def test_half_open_requeues_after_cooldown_and_breaker_can_reopen(self):
        c = fresh()
        core.create_identity(c, "pc", "pc", "mock-down")
        experiment.plan(c, "H", trials=1, families=["algorithms"], solver="pc", learn=False, conditions=("baseline",))
        experiment.work(c, POL, log=lambda *_: None)
        self.assertEqual(core.open_circuits(c), {"mock-down"})
        self.assertEqual(core.half_open(c, cooldown_s=3600), [])                   # too early
        c.execute("UPDATE circuits SET opened=opened-7200")
        self.assertEqual(core.half_open(c, cooldown_s=3600)[0][0], "mock-down")
        self.assertEqual(core.open_circuits(c), set())
        experiment.work(c, POL, log=lambda *_: None)                                # still down: re-opens
        self.assertEqual(core.open_circuits(c), {"mock-down"})
        self.assertEqual(c.execute("SELECT COUNT(*) FROM audit WHERE action='provider.half_open'").fetchone()[0], 1)

    def test_two_dbs_share_a_folder_and_restore_on_another_host(self):
        # data/ holds several DBs; each tick tags its anchor line, so one DB's anchors never accuse another
        from nexus import doctor
        from nexus.__main__ import tick
        d = tempfile.mkdtemp(); a, b = os.path.join(d, "a.db"), os.path.join(d, "b.db")
        ca, cb = fresh(a), fresh(b); tick(ca, POL, "beta"); tick(cb, POL, "beta")
        anchors = Path(d, "audit-anchors.log"); self.assertEqual(len(anchors.read_text().splitlines()), 2)
        from nexus.inspection import connect_ro
        for db in (a, b):
            self.assertEqual(doctor.problems(connect_ro(db), anchors_file=anchors, db_name=Path(db).name), [])
        # host B: copy the snapshot under the original name to a new folder, check it, keep working there
        h = tempfile.mkdtemp(); shutil.copy(a + ".snapshot", os.path.join(h, "a.db"))
        r = os.path.join(h, "a.db")
        self.assertEqual(cli(r, "doctor", "--db", r, "--anchors", str(anchors)).wait(30), 0)
        experiment.plan(connect(r), "H", trials=1, families=["algorithms"], learn=False, conditions=("baseline",))
        tick(connect(r), POL, "beta")
        self.assertTrue(verify_audit(connect_ro(r))[0])
        self.assertEqual(cli(r, "doctor", "--db", r, "--anchors", str(anchors)).wait(30), 0)
        # restored under another name: nothing to check is reported, not passed silently
        shutil.copy(r, os.path.join(h, "renamed.db"))
        self.assertEqual(doctor.problems(connect_ro(os.path.join(h, "renamed.db")), anchors_file=anchors,
                                         db_name="renamed.db")[0][1], "anchors_unchecked")
        # an untagged pre-tag line (it belongs to some other db) is not checked against this one, so no false alarm
        legacy = Path(h, "legacy-anchors.log"); legacy.write_text("2026-01-01T00:00:00 seq=2 hash=" + "e" * 64 + "\n"
                                                                  + anchors.read_text())
        self.assertEqual(doctor.problems(connect_ro(r), anchors_file=legacy, db_name="a.db"), [])

    def test_backup_verify_script_copies_checks_and_catches_tampering(self):
        src, dest = tempfile.mkdtemp(), os.path.join(tempfile.mkdtemp(), "bk")
        c = fresh(os.path.join(src, "x.db")); experiment.plan(c, "B", trials=1, families=["algorithms"]); Path(src, "notes.log").write_text("hi")
        run = lambda *a: subprocess.run([sys.executable, "scripts/backup_verify.py", *a], cwd=ROOT, capture_output=True,
                                        text=True, timeout=120)
        self.assertEqual(run(src, dest).returncode, 0)
        self.assertEqual(run("--check", dest).returncode, 0)
        Path(dest, "notes.log").write_text("changed")
        r = run("--check", dest); self.assertEqual(r.returncode, 1); self.assertIn("notes.log", r.stdout)
        self.assertNotEqual(run(src, dest).returncode, 0)                     # never overwrites an earlier backup

    def test_tick_snapshot_freshness_doctor_and_anchors(self):
        from nexus import doctor
        from nexus.__main__ import tick
        d = tempfile.mkdtemp(); db = os.path.join(d, "u.db")
        c = fresh(db); self.assertIsNone(tick(c, POL, "beta"))
        snap = Path(db + ".snapshot")
        self.assertEqual(oct(snap.stat().st_mode & 0o777), "0o640")
        self.assertFalse(Path(db + ".snapshot-wal").exists())
        s = sqlite3.connect(snap); self.assertEqual(s.execute("PRAGMA journal_mode").fetchone()[0], "delete"); s.close()
        os.chmod(d, 0o555)                                                          # a read-only reader can open the snapshot
        try:
            self.assertTrue(verify_audit(__import__("nexus.inspection", fromlist=["x"]).connect_ro(snap))[0])
        finally:
            os.chmod(d, 0o755)
        self.assertIn("seq=", Path(d, "tick-last-ok").read_text())
        anchors = Path(d, "audit-anchors.log")
        ro = __import__("nexus.inspection", fromlist=["x"]).connect_ro(db)
        self.assertEqual(doctor.problems(ro, max_tick_age_h=2, anchors_file=anchors), [])
        os.utime(Path(d, "tick-last-ok"), (0, 0))
        self.assertEqual(doctor.problems(ro, max_tick_age_h=2)[0][1], "tick_stale")
        import re
        forged = Path(d, "forged.log"); forged.write_text(re.sub(r"hash=\w+", "hash=" + "f" * 64, anchors.read_text()))
        self.assertEqual(doctor.problems(ro, anchors_file=forged)[0][1], "anchor_mismatch")
        self.assertEqual(cli(db, "doctor", "--db", db).wait(30), 0)
        Path(d, "STOP-ALL").touch()
        self.assertEqual(cli(db, "doctor", "--db", db, env={"NEXUS_STOP_ALSO": os.path.join(d, "STOP-ALL")}).wait(30), 1)

    def test_unreachable_stop_folder_fails_closed(self):
        # STOP-ALL on a network share or sync folder that vanished (unmounted, node down) must halt, not allow
        c = fresh(); experiment.plan(c, "A", trials=1, families=["algorithms"], learn=False, conditions=("baseline",))
        gone = os.path.join(tempfile.mkdtemp(), "unmounted-share", "STOP-ALL")
        from unittest import mock
        with mock.patch.dict(os.environ, {"NEXUS_STOP_ALSO": gone}):
            self.assertTrue(core.stopped())
            experiment.work(c, POL, log=lambda *_: None)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM jobs WHERE state='queued'").fetchone()[0], 3)
        db = os.path.join(tempfile.mkdtemp(), "d.db"); fresh(db).close()
        self.assertEqual(cli(db, "doctor", "--db", db, env={"NEXUS_STOP_ALSO": gone}).wait(30), 2)
        locked = Path(tempfile.mkdtemp(), "share"); locked.mkdir(); os.chmod(locked, 0)   # folder there, not readable
        try:
            self.assertTrue(core.stop_hit(locked / "STOP-ALL"))
            self.assertFalse(core.stop_hit(Path(tempfile.mkdtemp(), "STOP-ALL")))           # normal absence still runs
        finally:
            os.chmod(locked, 0o755)

    def test_stop_also_halts_workers(self):
        c = fresh(); experiment.plan(c, "A", trials=1, families=["algorithms"], learn=False, conditions=("baseline",))
        f = os.path.join(tempfile.mkdtemp(), "STOP-ALL"); Path(f).touch()
        from unittest import mock
        with mock.patch.dict(os.environ, {"NEXUS_STOP_ALSO": f}):
            self.assertTrue(core.stopped())
            experiment.work(c, POL, log=lambda *_: None)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM jobs WHERE state='queued'").fetchone()[0], 3)


class TickBudgets(unittest.TestCase):
    """Per-tick limits, overlap protection, the tick ledger and the workload view. Mock model, scratch DBs."""
    quiet = staticmethod(lambda *a, **k: None)

    def setUp(self):
        from unittest import mock
        self.d = tempfile.mkdtemp(); self.db = os.path.join(self.d, "b.db"); self.c = fresh(self.db)
        self._p = mock.patch("builtins.print", self.quiet); self._p.start()

    def tearDown(self):
        self._p.stop()

    def tick(self, **kw):
        from nexus.__main__ import tick
        return tick(self.c, POL, "beta", **kw)

    def finished(self):
        return [json.loads(r[0]) for r in self.c.execute("SELECT data FROM audit WHERE action='tick.finished' ORDER BY seq")]

    def count(self, q):
        return self.c.execute(q).fetchone()[0]

    def test_job_cost_counts_judge_calls_and_work_respects_it(self):
        self.assertEqual(core.job_cost({"attempts": 2}), 2)
        self.assertEqual(core.job_cost({"attempts": 2, "judge": "mock"}), 2 + core.JUDGE_CALLS)
        self.assertEqual(core.job_cost({"attempts": 2, "judge": "mock"}, judge=False), 2)
        core.remember(self.c, "beta", "algorithms", f"Task `{TASKS['roman_to_int']['desc']}` passed. Verified solution:\ndef f(): pass", {}, True)
        job = {"experiment": "J", "identity": "beta", "task": "roman_to_int", "condition": "sel:L", "attempts": 2, "judge": "mock"}
        core.enqueue(self.c, "solve", job)
        self.assertEqual(experiment.work(self.c, POL, log=self.quiet, budget=core.Budget(4)), 0)
        self.assertEqual(self.count("SELECT attempts FROM jobs"), 0)                    # tick budget: judge charged, not started
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit WHERE action='limit.max_model_calls'"), 1)
        from unittest import mock
        from nexus import models
        gen = models.MockModel.generate                                                 # the mock can't answer judge prompts
        judge_yes = lambda self, prompt, *a: ("yes", 1) if "Write a Python function" not in prompt else gen(self, prompt, *a)
        with mock.patch.object(models.MockModel, "generate", judge_yes):
            self.assertEqual(experiment.work(self.c, dict(POL, max_model_calls_per_run=4), log=self.quiet), 2)   # as before
        d = json.loads(self.count("SELECT detail FROM runs ORDER BY id LIMIT 1"))
        self.assertEqual(d["judge_calls"], 1)                                           # logged, not charged

    def test_cli_worker_lock_makes_tick_yield_between_claims(self):
        from nexus.__main__ import _worker_lock, _workers_active
        self.assertFalse(_workers_active(self.db))
        held = _worker_lock(self.db)                                                    # what `nexus experiment` holds
        self.assertTrue(_workers_active(self.db))
        experiment.plan(self.c, "G", trials=1, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        self.tick()
        self.assertEqual(self.count("SELECT COUNT(*) FROM runs"), 0)
        self.assertEqual(self.finished()[-1]["stopped_by"], "another worker active")
        second = _worker_lock(self.db)                                                  # sequential/parallel CLI workers coexist
        self.assertIsNotNone(second); second.close()
        held.close()
        self.assertFalse(_workers_active(self.db))
        p = subprocess.Popen([sys.executable, "-c", f"from nexus.__main__ import _worker_lock; f=_worker_lock({self.db!r}); "
                              "print('held', flush=True); import time; time.sleep(60)"], cwd=ROOT, stdout=subprocess.PIPE, text=True)
        self.assertEqual(p.stdout.readline().strip(), "held")
        self.assertTrue(_workers_active(self.db))
        p.kill(); p.wait()                                                              # kill -9: flock, not a pid file
        self.assertFalse(_workers_active(self.db))

    def peak_running(self, first, second):
        """Start CLI `first`, wait until it has a run, start `second`; return the peak of jobs running at once."""
        env = {**os.environ, "NEXUS_DB": self.db, "NEXUS_MOCK_DELAY": "0.3"}
        go = lambda args: subprocess.Popen([sys.executable, "-m", "nexus", *args], cwd=ROOT, env=env,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        a, peak = go(first), 0
        while self.count("SELECT COUNT(*) FROM runs") < 1:
            self.assertIsNone(a.poll()); time.sleep(0.02)
        b = go(second)
        while a.poll() is None or b.poll() is None:
            peak = max(peak, self.count("SELECT COUNT(*) FROM jobs WHERE state='running'")); time.sleep(0.01)
        self.assertEqual((a.returncode, b.returncode), (0, 0))
        return peak, b.stderr.read()

    def test_worker_started_mid_tick_waits_but_workers_still_share(self):
        experiment.plan(self.c, "W", trials=2, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        peak, err = self.peak_running(["tick", "--max-calls", "40"], ["work"])
        self.assertEqual(peak, 1)                                                       # tick isolation, separate processes
        self.assertIn("waiting for it to finish", err)
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE state!='done'"), 0)
        experiment.plan(self.c, "W2", trials=2, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        peak, err = self.peak_running(["work"], ["work"])
        self.assertEqual(peak, 2)                                                       # worker-to-worker concurrency kept
        self.assertEqual(err, "")

    def test_one_call_budget_spans_queue_and_replications_and_next_tick_continues(self):
        experiment.plan(self.c, "Q", trials=2, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        core.propose(self.c, "alpha", "Adopt memory recall for algorithms on mock", "b",
                     {"config": {"trials": 1, "protocol": "v2"}, "family": "algorithms", "condition": "memory"})
        queued0 = self.count("SELECT COUNT(*) FROM jobs WHERE state='queued'")
        self.tick(max_calls=4)
        f = self.finished()[-1]
        self.assertLessEqual(f["calls_charged"], 4)
        self.assertEqual(f["stopped_by"], "calls")
        self.assertLessEqual(self.count("SELECT COUNT(*) FROM runs"), 4)                 # actual calls within the charged bound
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit WHERE action='limit.max_model_calls'"), 1)
        self.assertEqual(self.count("SELECT COUNT(*) FROM proposals WHERE json_extract(evidence,'$.pending_replication') IS NOT NULL"), 0)
        for _ in range(20):                                                             # later ticks drain, then replicate
            self.tick(max_calls=4)
            if self.count("SELECT COUNT(*) FROM jobs WHERE state='queued'") == 0 and self.finished()[-1]["stopped_by"] is None:
                break
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE state NOT IN ('done','failed')"), 0)
        self.assertGreater(self.count("SELECT COUNT(*) FROM jobs"), queued0)            # the replication was planned and run
        ev = json.loads(self.count("SELECT evidence FROM proposals"))
        self.assertEqual(len(ev["replications"]), 1)
        self.assertTrue(all(t["calls_charged"] <= 4 for t in self.finished()))

    def test_quiet_hours_use_the_named_zone_and_cap_the_tick(self):
        from datetime import datetime
        from unittest import mock
        from zoneinfo import ZoneInfo
        from nexus.__main__ import quiet_left
        local = lambda *a: datetime(*a, tzinfo=ZoneInfo("Europe/Paris")).timestamp()
        with mock.patch.dict(os.environ, {"NEXUS_QUIET": "23:00-08:00 Europe/Paris"}):
            self.assertEqual(quiet_left(local(2026, 12, 25, 23, 0)), 0)
            self.assertEqual(quiet_left(local(2026, 12, 26, 3, 30)), 0)                    # a tick launchd runs on wake
            self.assertEqual(quiet_left(local(2026, 12, 26, 7, 59)), 0)
            self.assertEqual(quiet_left(local(2026, 12, 26, 8, 0)), 15 * 3600)
            self.assertEqual(quiet_left(local(2026, 12, 25, 22, 5)), 55 * 60)
            self.assertEqual(quiet_left(local(2026, 3, 29, 12, 0)), 11 * 3600)               # DST day: wall-clock hours
            self.assertEqual(quiet_left(datetime(2026, 12, 25, 22, 30, tzinfo=ZoneInfo("UTC")).timestamp()), 0)  # 23:30 in Paris
            with mock.patch.dict(os.environ, {"NEXUS_QUIET": "01:30-03:00 UTC"}):
                utc = lambda *a: datetime(*a, tzinfo=ZoneInfo("UTC")).timestamp()
                self.assertEqual(quiet_left(utc(2026, 12, 26, 1, 30)), 0)
                self.assertEqual(quiet_left(utc(2026, 12, 26, 1, 29)), 60)
                self.assertEqual(quiet_left(utc(2026, 12, 26, 3, 0)), 22.5 * 3600)
        self.assertIsNone(quiet_left())                                                 # '' = off (set for the suite)
        experiment.plan(self.c, "QH", trials=1, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        with mock.patch("nexus.__main__.quiet_left", lambda: 0):
            self.tick()
        self.assertEqual(self.count("SELECT COUNT(*) FROM runs"), 0)
        self.assertEqual(self.finished()[-1]["stopped_by"], "quiet hours")
        self.assertTrue(os.path.exists(os.path.join(self.d, "tick-last-ok")))           # bookkeeping still ran
        with mock.patch("nexus.__main__.quiet_left", lambda: 0.0001):                    # 22:59:59.9999: nothing new starts
            self.tick()
        self.assertEqual(self.count("SELECT COUNT(*) FROM runs"), 0)
        self.assertEqual(self.finished()[-1]["stopped_by"], "quiet hours")
        for bad in ("23:00-08:00", "25:00-08:00 UTC", "23:00-08:00 Mars/Base"):          # rejected before tick.started
            with mock.patch.dict(os.environ, {"NEXUS_QUIET": bad}), self.assertRaises(SystemExit):
                self.tick()
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit WHERE action='tick.started'"),
                         self.count("SELECT COUNT(*) FROM audit WHERE action='tick.finished'"))

    def sleeping(self, after_calls=1, jump=4 * 3600):
        """Patch the wall clock to jump `jump` seconds forward after the mock's Nth call: the machine slept mid-tick."""
        from unittest import mock
        from nexus import models
        real, gen, state = time.time, models.MockModel.generate, {"off": 0, "n": 0}
        def generate(m, prompt, *a):
            out = gen(m, prompt, *a)
            state["n"] += 1
            if state["n"] == after_calls:
                state["off"] = jump
            return out
        return (mock.patch("time.time", lambda: real() + state["off"]),
                mock.patch.object(models.MockModel, "generate", generate), state)

    def test_sleep_mid_tick_ends_the_time_budget_by_wall_clock(self):
        experiment.plan(self.c, "Z", trials=1, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        clock, gen, state = self.sleeping()
        with clock, gen:
            self.tick(max_seconds=600)
        self.assertEqual(state["n"], 1)                                                 # monotonic time would have kept going
        self.assertEqual(self.finished()[-1]["stopped_by"], "time")

    def test_a_call_hanging_into_quiet_hours_is_cut_off_and_not_blamed_on_the_provider(self):
        # A bare Ollama server: nothing server-side ends a hung call at 23:00, so the client must
        from types import SimpleNamespace
        from nexus import models
        seen = []

        class Hung:
            def generate(self, model_id, prompt, opts):
                seen.append(opts["timeout"]); time.sleep(1.5); raise TimeoutError("timed out")
        m = object.__new__(models.AiInfraModel)
        m.alias, m.m, m.p = "local-large", {"id": "x"}, Hung()
        m.TaskSpec, m.security = (lambda **k: None), SimpleNamespace(redact=lambda p: (p, 0))
        m._check, m._log = (lambda *a: None), (lambda *a: None)
        try:
            core.no_calls_after = time.time() + 6
            with self.assertRaises(core.Stopped):
                m.generate("p")
            self.assertLessEqual(seen[-1], 2)                       # each of ai-infra's 2 tries ends before 23:00
            core.no_calls_after = None
            with self.assertRaises(models.ModelUnavailable):      # outside quiet hours a hang is a provider failure
                m.generate("p")
            self.assertEqual(seen[-1], 300)
        finally:
            core.no_calls_after = None

    def test_quiet_hours_stop_a_job_mid_way_and_roll_it_back(self):
        from unittest import mock
        core.enqueue(self.c, "solve", {"experiment": "Q", "identity": "beta", "task": "parse_date", "condition": "baseline",
                                       "attempts": 2, "trial": 0})                      # attempt 1 fails on mock; 2 would retry
        clock, gen, state = self.sleeping()                                             # claimed 22:50, sleep, wake 02:50
        with clock, gen, mock.patch("nexus.__main__.quiet_left", lambda: 600):
            self.tick()
        self.assertEqual(state["n"], 1)                                                 # no model call after 23:00
        self.assertEqual(self.count("SELECT COUNT(*) FROM runs"), 0)                     # nothing partial committed
        self.assertEqual(self.count("SELECT state || attempts FROM jobs"), "queued0")    # requeued, no attempt spent
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit WHERE action='job.rolled_back'"), 1)
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit WHERE action='limit.quiet_hours'"), 1)
        self.assertEqual(self.finished()[-1]["stopped_by"], "quiet hours")
        from nexus import models, retrieval                                             # judge calls are guarded too
        core.no_calls_after, n = time.time() - 1, retrieval.judge_calls
        try:
            with self.assertRaises(core.Stopped):
                retrieval.judge(models.MockModel("mock"), "task", "lesson")
        finally:
            core.no_calls_after = None
        self.assertEqual(retrieval.judge_calls, n)

    def test_judge_circuit_needs_consecutive_failures(self):
        from unittest import mock
        from nexus import models
        core.remember(self.c, "beta", "algorithms", f"Task `{TASKS['roman_to_int']['desc']}` passed. Verified solution:\n{TASKS['roman_to_int']['ref']}", {}, True)
        for i in range(4):
            core.enqueue(self.c, "solve", {"experiment": "F", "identity": "beta", "task": "roman_to_int", "condition": "sel:L",
                                           "attempts": 2, "judge": "mock-flaky", "trial": i})
        gen, n = models.MockModel.generate, {"judge": 0}
        def flaky(m, prompt, *a):
            if "Write a Python function" in prompt:
                return gen(m, prompt, *a)
            n["judge"] += 1
            if n["judge"] % 2:                                                          # fail, ok, fail, ok, ...: never 3 in a row
                raise models.ModelUnavailable("transient")
            return "yes", 1
        with mock.patch.object(models.MockModel, "generate", flaky):
            experiment.work(self.c, dict(POL, allowed_models=POL["allowed_models"] + ["mock-flaky"]), log=self.quiet)
        self.assertGreaterEqual(n["judge"], 6)                                          # 3+ failures in one run
        self.assertEqual(core.open_circuits(self.c), set())
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE state!='done'"), 0)

    def test_unblock_keeps_jobs_parked_while_their_other_circuit_is_open(self):
        core.create_identity(self.c, "pc", "pc", "mock-down")
        core.enqueue(self.c, "solve", {"experiment": "U", "identity": "pc", "task": "rle_encode", "condition": "sel:L", "judge": "mock-j"})
        core.block_model(self.c, "mock-down", "down"); core.block_model(self.c, "mock-j", "down")
        self.assertEqual(core.unblock_model(self.c, "mock-j", "operator"), 0)           # solver still down: stays parked
        self.assertEqual(self.count("SELECT state FROM jobs"), "blocked")
        self.assertEqual(core.unblock_model(self.c, "mock-down", "operator"), 1)

    def test_lock_files_are_shared_by_users_and_symlinks(self):
        from nexus.__main__ import _lock_file, _worker_lock, _workers_active
        _lock_file(self.db, ".workers.lock").close()
        lock = self.db + ".workers.lock"
        self.assertEqual(os.stat(lock).st_mode & 0o777, 0o664)
        os.chmod(lock, 0o444)                                                           # another user's file: flock needs no write
        link = os.path.join(tempfile.mkdtemp(), "link.db"); os.symlink(self.db, link)
        held = _worker_lock(link, exclusive=True)
        self.assertIsNotNone(held)
        self.assertTrue(_workers_active(self.db))                                       # same lock through the symlink
        held.close()
        self.assertFalse(_workers_active(self.db))

    def test_time_budget_starts_no_job_after_deadline(self):
        experiment.plan(self.c, "T", trials=1, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        self.tick(max_seconds=0)
        self.assertEqual(self.count("SELECT COUNT(*) FROM runs"), 0)
        self.assertEqual(self.finished()[-1]["stopped_by"], "time")
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit WHERE action='limit.time'"), 1)
        self.assertTrue(Path(self.d, "tick-last-ok").exists())                          # bookkeeping still done

    def test_replications_per_tick_are_capped_and_pending_ones_go_first(self):
        mk = lambda t: core.propose(self.c, "alpha", f"Adopt memory recall for {t} on mock", "b",
                                    {"config": {"trials": 1, "protocol": "v2"}, "family": "algorithms", "condition": "memory"})
        p1, p2 = mk("a"), mk("b")
        ev2 = json.loads(self.count(f"SELECT evidence FROM proposals WHERE id={p2}")); ev2["pending_replication"] = "repX"
        self.c.execute("UPDATE proposals SET evidence=? WHERE id=?", (json.dumps(ev2), p2))
        self.tick(max_replications=1)
        reps = self.finished()[-1]["replications"]
        self.assertEqual([r["proposal"] for r in reps], [p2])
        self.assertIsNone(json.loads(self.count(f"SELECT evidence FROM proposals WHERE id={p1}")).get("pending_replication"))

    def test_overlapping_tick_is_skipped(self):
        import fcntl
        lock = open(self.db + ".tick.lock", "w"); fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            self.tick()
        finally:
            lock.close()
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit WHERE action LIKE 'tick.%'"), 0)
        self.tick()
        self.assertEqual(len(self.finished()), 1)                                       # lock released with the holder

    def test_tick_yields_model_work_to_a_live_worker_but_keeps_bookkeeping(self):
        experiment.plan(self.c, "W", trials=1, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        other = connect(self.db)
        job = core.claim(other, worker="operator:1")                                    # e.g. a running `nexus experiment`
        self.tick()
        self.assertEqual(self.count("SELECT COUNT(*) FROM runs"), 0)
        self.assertEqual(self.finished()[-1]["stopped_by"], "another worker active")
        self.assertEqual(self.count(f"SELECT state FROM jobs WHERE id={job['id']}"), "running")
        self.assertTrue(Path(self.d, "tick-last-ok").exists())

    def test_interrupted_tick_is_reported_and_workload_estimates_remaining_work(self):
        from nexus import doctor, inspection
        experiment.plan(self.c, "R", trials=1, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        self.tick(max_calls=2)
        audit(self.c, "host:1", "tick.started", limits={"calls": 2, "seconds": 60, "replications": 1})   # then killed
        ro = inspection.connect_ro(self.db)
        w = inspection.workload(ro)
        left = self.count("SELECT COUNT(*) FROM jobs WHERE state='queued'")
        self.assertEqual(w["estimate"]["max_calls"], 2 * left)
        self.assertEqual(w["estimate"]["ticks_needed_at_current_limits"], left)
        self.assertTrue(w["recent_ticks"][0].get("interrupted_or_running"))
        self.assertEqual(w["recent_ticks"][1]["calls_charged"], 2)
        self.assertEqual(w["measured_24h"]["solver_calls"], self.count("SELECT COUNT(*) FROM runs"))
        codes = [p[1] for p in doctor.problems(ro, now=time.time() + 3 * 3600)]
        self.assertIn("tick_interrupted", codes)
        self.assertNotIn("tick_interrupted", [p[1] for p in doctor.problems(ro)])     # a tick in progress is not a problem
        from nexus.dashboard import home
        self.assertIn("Recent ticks", home(ro, self.db, None))


class TickStress(TickBudgets):
    """Budgets under pressure, provider outages, kills and restarts. After each, nothing partial or invalid is
    committed (assert_consistent) and unfinished work is still recoverable. Mock model, scratch DBs."""
    def judging(self):
        from unittest import mock
        from nexus import models
        gen = models.MockModel.generate
        yes = lambda m, prompt, *a: ("yes", 1) if "Write a Python function" not in prompt else gen(m, prompt, *a)
        return mock.patch.object(models.MockModel, "generate", yes)

    def assert_consistent(self):
        q = self.count
        self.assertEqual(q("SELECT COUNT(*) FROM runs r LEFT JOIN jobs j ON j.id=r.job_id WHERE j.state IS NOT 'done'"), 0)
        self.assertEqual(q("SELECT COUNT(*) FROM jobs j WHERE state='done' AND NOT EXISTS(SELECT 1 FROM runs WHERE job_id=j.id)"), 0)
        self.assertEqual(q("SELECT COUNT(*) FROM (SELECT 1 FROM runs GROUP BY job_id HAVING MAX(attempt)!=COUNT(*))"), 0)
        self.assertEqual(q("SELECT COALESCE(SUM(passes+fails),0) FROM credibility"), q("SELECT COUNT(*) FROM runs"))
        learned = q("SELECT COUNT(*) FROM jobs WHERE state='done' AND json_extract(payload,'$.learn') AND json_extract(result,'$.passed')")
        self.assertEqual(q("SELECT COUNT(*) FROM memories WHERE json_extract(evidence,'$.evaluator') IS NOT NULL"), 2 * learned)  # + shared copy
        self.assertTrue(verify_audit(self.c)[0])

    def actual_calls(self):
        return self.count("SELECT COUNT(*) FROM runs") + self.count(
            "SELECT COALESCE(SUM(j),0) FROM (SELECT MAX(json_extract(detail,'$.judge_calls')) j FROM runs GROUP BY job_id)")

    def test_judge_calls_never_push_a_tick_past_its_budget(self):
        core.remember(self.c, "beta", "algorithms", f"Task `{TASKS['roman_to_int']['desc']}` passed. Verified solution:\n{TASKS['roman_to_int']['ref']}", {}, True)
        for i in range(3):
            core.enqueue(self.c, "solve", {"experiment": "J", "identity": "beta", "task": "roman_to_int", "condition": "sel:L",
                                           "attempts": 2, "judge": "mock", "trial": i})
            core.enqueue(self.c, "solve", {"experiment": "J", "identity": "beta", "task": "rle_encode", "condition": "baseline",
                                           "attempts": 2, "trial": i})
        before = 0
        with self.judging():
            for cap in (4, 5, 6, 3, 7, 9, 9, 9):                                         # 5 = one judge job exactly
                self.tick(max_calls=cap)
                f, now = self.finished()[-1], self.actual_calls()
                self.assertLessEqual(now - before, f["calls_charged"]); self.assertLessEqual(f["calls_charged"], cap)
                before = now
                self.assert_consistent()
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE state!='done'"), 0)
        self.assertEqual(self.count("SELECT MAX(attempts) FROM jobs"), 1)                # refusals never spent an attempt
        from nexus import inspection
        m = inspection.workload(inspection.connect_ro(self.db))["measured_24h"]
        self.assertEqual((m["solver_calls"], m["judge_calls"]), (6, 3))                  # measured, not the worst case (24)
        self.assertEqual(m["calls_charged_by_ticks"], sum(t["calls_charged"] for t in self.finished()))

    def test_deadline_mid_job_lets_that_job_finish_and_commit_whole(self):
        experiment.plan(self.c, "D", trials=2, families=["ledger-dates"], solver="beta", conditions=("baseline",))
        os.environ["NEXUS_MOCK_DELAY"] = "0.15"
        try:
            self.tick(max_seconds=0.2)
        finally:
            del os.environ["NEXUS_MOCK_DELAY"]
        f = self.finished()[-1]
        self.assertEqual(f["stopped_by"], "time")
        self.assertGreaterEqual(f["jobs"], 1)
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE state='running'"), 0)
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE state='queued' AND attempts>0"), 0)
        self.assert_consistent()

    def test_several_replications_share_one_budget_and_each_lands_once(self):
        for fam in ("algorithms", "ledger-dates", "ledger-money"):
            core.propose(self.c, "alpha", f"Adopt memory recall for {fam} on mock", "b",
                         {"config": {"trials": 1, "protocol": "v2"}, "family": fam, "condition": "memory"})
        for _ in range(40):
            self.tick(max_calls=5, max_replications=3)
            self.assertLessEqual(self.finished()[-1]["calls_charged"], 5)
            self.assert_consistent()
            if all(json.loads(r[0]).get("replications") for r in self.c.execute("SELECT evidence FROM proposals")):
                break
        evs = [json.loads(r[0]) for r in self.c.execute("SELECT evidence FROM proposals")]
        self.assertEqual([len(e["replications"]) for e in evs], [1, 1, 1])
        self.assertFalse(any("pending_replication" in e for e in evs))
        self.assertEqual(self.count("SELECT COUNT(DISTINCT json_extract(payload,'$.experiment')) FROM jobs"), 3)  # no duplicate plans
        self.assertGreater(len(self.finished()), 3)                                       # it really took several ticks

    def test_judge_outage_opens_the_judge_circuit_not_the_solvers(self):
        core.remember(self.c, "beta", "algorithms", f"Task `{TASKS['roman_to_int']['desc']}` passed. Verified solution:\n{TASKS['roman_to_int']['ref']}", {}, True)
        for i in range(3):
            core.enqueue(self.c, "solve", {"experiment": "O", "identity": "beta", "task": "roman_to_int", "condition": "sel:L",
                                           "attempts": 2, "judge": "mock-down", "trial": i})
        core.enqueue(self.c, "solve", {"experiment": "O", "identity": "beta", "task": "rle_encode", "condition": "baseline", "attempts": 2})
        self.tick(max_calls=100)
        self.assertEqual(core.open_circuits(self.c), {"mock-down"})
        self.assertEqual(self.count("SELECT group_concat(state) FROM (SELECT state FROM jobs ORDER BY id)"), "blocked,blocked,blocked,done")
        self.assert_consistent()
        self.assertEqual(core.half_open(self.c, cooldown_s=0), [("mock-down", 3)])         # recoverable, attempts reset
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE state='queued' AND attempts=0"), 3)

    def test_solver_outage_and_slow_provider_inside_a_tick(self):
        core.create_identity(self.c, "pc", "pc", "mock-down")
        experiment.plan(self.c, "P", trials=1, families=["algorithms"], solver="pc", learn=False, conditions=("baseline",))
        experiment.plan(self.c, "M", trials=1, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        self.tick(max_calls=100)
        self.assertEqual(core.open_circuits(self.c), {"mock-down"})
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE json_extract(payload,'$.experiment')='M' AND state!='done'"), 0)
        self.assertEqual(self.count("SELECT COUNT(*) FROM runs WHERE model='mock-down'"), 0)
        self.assertLessEqual(self.finished()[-1]["calls_charged"], 100)
        self.assert_consistent()
        from unittest import mock                                                        # a call that times out
        from nexus import models
        experiment.plan(self.c, "S", trials=1, families=["algorithms"], solver="beta", learn=False, conditions=("baseline",))
        def slow(m, prompt, *a):
            raise models.ModelUnavailable("timed out after 300 s")
        with mock.patch.object(models.MockModel, "generate", slow):
            self.tick(max_calls=100)
        self.assertIn("mock", core.open_circuits(self.c))                                # parked, not burned through
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE json_extract(payload,'$.experiment')='S' AND state='failed'"), 0)
        self.assert_consistent()

    def test_killed_tick_commits_nothing_partial_and_the_next_tick_recovers(self):
        experiment.plan(self.c, "K", trials=2, families=["ledger-dates"], solver="beta", conditions=("baseline", "memory"))
        env = {**os.environ, "NEXUS_DB": self.db, "NEXUS_MOCK_DELAY": "0.3", "NEXUS_LEASE_S": "1.5"}
        p = subprocess.Popen([sys.executable, "-m", "nexus", "tick"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while not (self.count("SELECT COUNT(*) FROM runs") and self.count("SELECT COUNT(*) FROM jobs WHERE state='running'")):
            self.assertIsNone(p.poll()); time.sleep(0.01)
        p.send_signal(signal.SIGKILL); p.wait()
        self.assert_consistent()                                                         # the in-flight job left nothing
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE state='running'"), 1)
        from nexus import inspection
        self.assertTrue(inspection.workload(inspection.connect_ro(self.db))["recent_ticks"][0]["interrupted_or_running"])
        self.tick()                                                                      # dead lease still live: yields
        self.assertEqual(self.finished()[-1]["stopped_by"], "another worker active")
        time.sleep(1.6)
        self.tick()                                                                      # lease expired: reclaimed, drained
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit WHERE action='job.lease_reclaimed'"), 1)
        self.assertEqual(self.count("SELECT COUNT(*) FROM jobs WHERE state!='done'"), 0)
        self.assertGreater(self.count("SELECT COUNT(*) FROM memories"), 0)
        self.assert_consistent()


for _n in [n for n in vars(TickBudgets) if n.startswith("test_")]:
    setattr(TickStress, _n, None)   # TickStress reuses TickBudgets' helpers, not its tests


class FrozenSelector(unittest.TestCase):
    def test_s_reproduces_its_recorded_e5c_numbers(self):
        """S is frozen (E5c); refactors such as core.format_conflict must not move it."""
        from nexus import bench_e5c
        r = bench_e5c.run(["S"])["S"]
        self.assertEqual((r["precision"], r["recall"], r["f1"], r["false_injection"], r["twin_false_injection"]),
                         (0.565, 0.391, 0.462, 0.739, 0.5))


class MockJudge(unittest.TestCase):
    def test_mock_answers_judge_prompts_so_judge_selectors_smoke_test_offline(self):
        from nexus import models, retrieval
        m = models.load("mock")
        desc = TASKS["roman_to_int"]["desc"]
        self.assertTrue(retrieval.judge(m, desc, f"Task `{desc}` passed. Verified solution:\ndef f(): pass"))
        self.assertFalse(retrieval.judge(m, desc, "Task `zz qq` passed."))
        p = retrieval.JUDGE_PROMPT.format(task="zz qq\nconvert roman numerals", lesson="first line\nroman numerals rule")
        self.assertEqual(m.generate(p)[0], "yes")                                       # words on later lines count (re.S)
        c = fresh()
        core.remember(c, "beta", "algorithms", f"Task `{desc}` passed. Verified solution:\ndef f(): pass", {}, True)
        core.enqueue(c, "solve", {"experiment": "J", "identity": "beta", "task": "roman_to_int", "condition": "sel:L",
                                  "attempts": 2, "judge": "mock"})
        experiment.work(c, POL, log=lambda *_: None)
        self.assertEqual(c.execute("SELECT state FROM jobs").fetchone()[0], "done")
        self.assertEqual(json.loads(c.execute("SELECT detail FROM runs").fetchone()[0])["memories"], [1])
