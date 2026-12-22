"""python3 -m nexus <command>.  Run with --help for the command list."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import core, experiment, models
from .db import DB_PATH, audit, connect, snapshot, verify_audit


def _allowed(pol, model):
    if model not in pol["allowed_models"]:
        raise SystemExit(f"model {model!r} not in policy.json allowed_models")


def _treatments(s: dict):
    """(condition, stats with treat_* keys) for every treatment in a family's report entry."""
    if "memory_first" in s:
        yield "memory", {k.replace("memory", "treat"): v for k, v in s.items() if not isinstance(v, dict)}
    for cond, sub in s.items():
        if isinstance(sub, dict):
            yield cond, sub


def file_proposals(c, rep: dict, config: dict, author: str) -> list:
    """Evidence-driven proposals per family and condition: adopt where it helped (p<0.05) without
    misleading any paired case; restrict where it was significantly worse (p<0.05)."""
    pids = []
    for fam, s in rep["families"].items():
        for cond, st in _treatments(s):
            ev = {"family": fam, "condition": cond, "stats": st, "config": {**config, "families": [fam]}, "replications": []}
            if (st["p_treat_better"] or 1) < 0.05 and st["pairs_misled"] == 0:
                pids.append(core.propose(c, author, f"Adopt {cond} recall for {fam} on {config['model']}",
                            f"First-try {st['treat_first']} vs baseline {st['baseline_first']} (p={st['p_treat_better']}).", ev))
            # E4: 1-2 discordant pairs per 9 occur with *identical* prompts (sampling noise), so restriction needs significance
            if st["pairs_misled"] > 0 and (st["p_treat_worse"] or 1) < 0.05:
                pids.append(core.propose(c, author, f"Restrict {cond} recall for {fam} on {config['model']}: misled {st['pairs_misled']} paired cases",
                            "Recalled lessons caused failures where the paired baseline passed.", ev))
    return pids


def replicate(c, pid: int, solver: str, pol, budget=None) -> dict:
    """Independent re-run of a proposal's experiment: new experiment id, fresh hidden cases, no learning step.
    The experiment id and its trials/conditions are pinned in evidence.pending_replication on first call; later
    calls (ticks) finish draining it. Nothing (stats, verdict, replication entry) is written until every planned
    job is done or failed. Any failed job makes the verdict 'incomplete' (reproduced=None), never a negative."""
    row = c.execute("SELECT title, evidence FROM proposals WHERE id=?", (pid,)).fetchone()
    ev = json.loads(row["evidence"])
    cfg, fam, cond = ev["config"], ev["family"], ev.get("condition", "memory")
    exp_id = ev.get("pending_replication")
    if not exp_id:
        exp_id = time.strftime(f"rep{pid}-%Y%m%d-%H%M%S")
        experiment.plan(c, exp_id, cfg.get("trials", 3), cfg.get("protocol", "v2"), [fam], learner=solver, solver=solver,
                        learn=False, conditions=("baseline", cond))
        ev["pending_replication"] = exp_id
        c.execute("UPDATE proposals SET evidence=? WHERE id=?", (json.dumps(ev), pid))
        audit(c, "evaluator", "proposal.replication_started", id=pid, experiment=exp_id)
    experiment.work(c, pol, experiment=exp_id, budget=budget)
    states = {r[0]: r[1] for r in c.execute("SELECT state, COUNT(*) FROM jobs WHERE json_extract(payload, '$.experiment')=? "
                                            "GROUP BY state", (exp_id,))}
    if set(states) - {"done", "failed"}:          # queued / running / blocked: finish on a later tick
        return {"experiment": exp_id, "status": "pending", "jobs": states}
    s = dict(_treatments(experiment.report(c, exp_id)["families"].get(fam, {}))).get(cond, {})
    if states.get("failed"):
        ok, verdict = None, "incomplete"
    elif row["title"].startswith("Restrict"):
        ok = (s.get("p_treat_worse") or 1) < 0.05
        verdict = "reproduced" if ok else "not reproduced"
    else:
        ok = (s.get("p_treat_better") or 1) < 0.05 and s.get("pairs_misled", 1) == 0
        verdict = "reproduced" if ok else "not reproduced"
    ev = json.loads(c.execute("SELECT evidence FROM proposals WHERE id=?", (pid,)).fetchone()[0])
    ev.pop("pending_replication", None)
    ev.setdefault("replications", []).append({"experiment": exp_id, "solver": solver, "stats": s, "jobs": states,
                                              "reproduced": ok, "verdict": verdict})
    c.execute("UPDATE proposals SET evidence=? WHERE id=?", (json.dumps(ev), pid))
    audit(c, "evaluator", "proposal.replicated", id=pid, experiment=exp_id, reproduced=ok, verdict=verdict)
    return ev["replications"][-1]


def _lock_file(db_path: Path, suffix: str):
    """Open (creating 0664) the lock file beside the DB's real path. Read-only is enough for flock, so a tick running as
    another user (e.g. a service account) and an operator's CLI share it; a symlinked DB path maps to the same file."""
    real = Path(db_path).resolve()
    fd = os.open(real.with_name(real.name + suffix), os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW, 0o664)   # never through a planted symlink
    try:
        os.fchmod(fd, 0o664)   # umask-proof, when we own it
    except PermissionError:
        pass
    return os.fdopen(fd, "r")


def _worker_lock(db_path: Path, exclusive: bool = False, wait: bool = False):
    """CLI workers (experiment / work / replicate) hold this shared for their lifetime, so a tick sees them even
    between job claims, when no lease is live; a tick holds it exclusive through its model work. Returns the open
    file, or None if it can't be had without waiting. wait=True: block until it can (a worker arriving mid-tick)."""
    import fcntl
    f = _lock_file(db_path, ".workers.lock")
    mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
    try:
        fcntl.flock(f, mode | fcntl.LOCK_NB)
        return f
    except BlockingIOError:
        if not wait:
            f.close(); return None
    print("a tick is doing model work on this database; waiting for it to finish (bounded by its time budget)",
          file=sys.stderr, flush=True)
    fcntl.flock(f, mode)
    return f


def _workers_active(db_path: Path) -> bool:
    """Probe only (tests, diagnostics): True if a CLI worker or a tick holds the worker lock."""
    f = _worker_lock(db_path, exclusive=True)
    if f:
        f.close()
    return f is None


def tick_limits(pol, max_calls=None, max_seconds=None, max_replications=None) -> dict:
    """Per-tick limits: flag, else NEXUS_TICK_* env, else default. Calls never exceed policy max_model_calls_per_run."""
    env = lambda k, d: float(os.environ.get(k, d))
    calls = int(max_calls if max_calls is not None else env("NEXUS_TICK_MAX_CALLS", pol["max_model_calls_per_run"]))
    return {"calls": min(calls, pol["max_model_calls_per_run"]),
            "seconds": max_seconds if max_seconds is not None else env("NEXUS_TICK_MAX_S", 2400),
            "replications": int(max_replications if max_replications is not None else env("NEXUS_TICK_MAX_REPLICATIONS", 1))}


def quiet_left(now: float = None):
    """Seconds until the tick's quiet window starts; 0 inside it; None if off.
    NEXUS_QUIET='HH:MM-HH:MM Area/City' in the zone named here, not the machine's, e.g. '22:00-06:00 UTC'; unset or '' = off."""
    from datetime import datetime, timedelta
    from zoneinfo import ZoneInfo
    spec = os.environ.get("NEXUS_QUIET", "").strip()
    if not spec:
        return None
    span, tz = spec.split()
    (sh, sm), (eh, em) = ((int(h), int(mm)) for h, mm in (x.split(":") for x in span.split("-")))
    if not (0 <= sh < 24 and 0 <= eh < 24 and 0 <= sm < 60 and 0 <= em < 60):
        raise ValueError(f"time out of range in {span!r}")
    start, end = sh * 60 + sm, eh * 60 + em
    t = datetime.fromtimestamp(time.time() if now is None else now, ZoneInfo(tz))
    m = t.hour * 60 + t.minute
    if (start <= m or m < end) if start > end else (start <= m < end):
        return 0
    nxt = t.replace(hour=start // 60, minute=start % 60, second=0, microsecond=0)
    return ((nxt if nxt > t else nxt + timedelta(days=1)) - t).total_seconds()   # no DST switch between 08:00 and 23:00


def tick(c, pol, solver, max_calls=None, max_seconds=None, max_replications=None):
    """One scheduled cycle (launchd/systemd timer): honour STOP, verify audit, half-open old circuits, drain the queue
    and replicate open proposals (pending ones first) within ONE shared budget of model calls, seconds and
    replications, revalidate, anchor the audit head, write a consistent snapshot, and only then mark the tick ok.
    Only one tick runs per database (flock); a tick does no model work while another worker holds a live lease
    (e.g. an operator's `nexus experiment`), but still does the bookkeeping. tick.started / tick.finished audit
    entries are the run ledger: a started tick with no finish was interrupted, and the next tick simply continues
    (jobs are leased, replications pinned)."""
    import fcntl
    try:   # a bad setting must fail before tick.started, not crash every tick after it
        quiet_left()
    except Exception as e:  # noqa: BLE001
        raise SystemExit(f"invalid NEXUS_QUIET {os.environ.get('NEXUS_QUIET')!r} ({e!r}); expected 'HH:MM-HH:MM Area/City' or ''")
    db_path = Path(c.execute("PRAGMA database_list").fetchone()[2])
    with _lock_file(db_path, ".tick.lock") as lock:   # released on close, crash or kill
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("another tick holds the lock; skipped"); return
        _tick(c, pol, solver, db_path, tick_limits(pol, max_calls, max_seconds, max_replications))


def _tick(c, pol, solver, db_path, lim):
    if core.stopped():
        print("STOP present; tick skipped"); return
    ok, n, bad = verify_audit(c)
    if not ok:
        raise SystemExit(f"audit chain broken at seq {bad}; refusing to run")
    t0 = time.time()
    audit(c, core.WORKER, "tick.started", limits=lim)
    for model, jobs in core.half_open(c):
        print(f"circuit half-open for {model}: {jobs} jobs requeued")
    quiet = quiet_left()   # no job starts in quiet hours, including a missed tick launchd runs on wake
    budget, reps = core.Budget(lim["calls"], lim["seconds"]), []
    if quiet is not None:
        budget.no_calls_after = time.time() + quiet   # hard: no model call after it, even mid-job or after a sleep
    held = None if quiet == 0 else _worker_lock(db_path, exclusive=True)   # kept through model work: a CLI worker started now waits
    busy = held is None or c.execute("SELECT COUNT(*) FROM jobs WHERE state='running' AND lease_until > ?", (time.time(),)).fetchone()[0]
    if quiet == 0:
        budget.reason = "quiet hours"
        print("quiet hours (NEXUS_QUIET); no model work this tick")
    elif busy:
        budget.reason = "another worker active"
        print("another worker is running (live lease or worker lock); no model work this tick")
    else:
        experiment.work(c, pol, budget=budget)
        rows = c.execute("SELECT id, author, evidence FROM proposals WHERE status='proposed' ORDER BY id").fetchall()
        due = [r for r in rows if json.loads(r["evidence"]).get("pending_replication")]
        due += [r for r in rows if not json.loads(r["evidence"]).get("pending_replication") and "config" in (ev := json.loads(r["evidence"]))
                and not ev.get("replications") and r["author"] != solver]
        for r in due[:lim["replications"]]:
            if core.stopped() or budget.reason:
                break
            reps.append({"proposal": r["id"], **replicate(c, r["id"], solver, pol, budget)})
            print("replicating proposal", r["id"], reps[-1])
        if len(due) > lim["replications"]:
            print(f"{len(due) - lim['replications']} replication(s) deferred to later ticks")
    if held:
        held.close()
    from .revalidate import sweep
    print("revalidation sweep:", sweep(c, actor="tick"))   # deterministic, no model calls
    audit(c, core.WORKER, "tick.finished", seconds=round(time.time() - t0, 1), calls_charged=budget.used, jobs=budget.jobs,
          stopped_by=budget.reason or ("stop" if core.stopped() else None),
          replications=[{"proposal": x["proposal"], "status": x.get("status") or x.get("verdict")} for x in reps],
          queued=c.execute("SELECT COUNT(*) FROM jobs WHERE state='queued'").fetchone()[0])
    head = c.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    if head:  # copy this file off-box (another machine) so even a full rewrite of the db is detectable
        with open(db_path.parent / "audit-anchors.log", "a") as f:
            f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} seq={head['seq']} hash={head['hash']} db={db_path.name}\n")
    print("snapshot:", snapshot(c, db_path.with_name(db_path.name + ".snapshot")))
    last = db_path.parent / "tick-last-ok"
    tmp = last.with_name(last.name + ".tmp")
    tmp.write_text(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} seq={head['seq'] if head else 0} hash={head['hash'] if head else ''}\n")
    os.replace(tmp, last)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="nexus")
    sp = ap.add_subparsers(dest="cmd", required=True)
    i = sp.add_parser("init"); i.add_argument("--model", default="mock")
    ci = sp.add_parser("identity"); ci.add_argument("id"); ci.add_argument("model")
    e = sp.add_parser("experiment")
    e.add_argument("--trials", type=int, default=3); e.add_argument("--protocol", default="v2", choices=["v1", "v2"])
    e.add_argument("--families", nargs="*"); e.add_argument("--learner", default="alpha"); e.add_argument("--solver", default="beta")
    e.add_argument("--no-learn", action="store_true"); e.add_argument("--include-learn-tasks", action="store_true")
    e.add_argument("--tag", default="")
    e.add_argument("--conditions", nargs="*", default=["baseline", "memory"])
    e.add_argument("--feedback", default="single", choices=["single", "rich"])
    e.add_argument("--judge", default=None, help="model alias for judge-based selectors (sel:L, sel:HY)")
    e.add_argument("--renders", default=None, help="frozen JSON of pre-rendered lessons for rep:R1..R4 (E12)")
    w = sp.add_parser("work"); w.add_argument("--experiment")
    ub = sp.add_parser("unblock"); ub.add_argument("model")
    r = sp.add_parser("report"); r.add_argument("exp_id")
    sp.add_parser("status")
    sp.add_parser("audit")
    x = sp.add_parser("explain-recall", help="read-only: which lessons the label-free selector would show, and why")
    x.add_argument("desc", help="a task description, or a task name from tasks.py"); x.add_argument("--identity", default="beta")
    rb = sp.add_parser("rebind"); rb.add_argument("identity"); rb.add_argument("model")
    d = sp.add_parser("decide"); d.add_argument("pid", type=int); d.add_argument("status", choices=["accepted", "rejected"])
    d.add_argument("--note", default=""); d.add_argument("--actor", default="operator")
    rp = sp.add_parser("replicate"); rp.add_argument("pid", type=int); rp.add_argument("--solver", default="beta")
    t = sp.add_parser("tick"); t.add_argument("--solver", default="beta")
    t.add_argument("--max-calls", type=int); t.add_argument("--max-seconds", type=float); t.add_argument("--max-replications", type=int)
    db = sp.add_parser("dashboard", help="read-only live dashboard on 127.0.0.1")
    db.add_argument("--db", default=None); db.add_argument("--port", type=int, default=8770)
    ins = sp.add_parser("inspect", help="read-only: lessons | lesson ID | experiments | health | attribution | workload")
    ins.add_argument("what", choices=["lessons", "lesson", "experiments", "health", "attribution", "workload"])
    ins.add_argument("id", nargs="?"); ins.add_argument("--db", default=None); ins.add_argument("--experiment", nargs="*")
    sp.add_parser("stop", help="touch the STOP file: every worker loop and tick halts (resume: delete it)")
    bk = sp.add_parser("backup", help="consistent online snapshot of the database to DEST"); bk.add_argument("dest")
    dr = sp.add_parser("doctor", help="read-only health verdict; exit 0 ok, 1 warning, 2 critical")
    dr.add_argument("--db", default=None); dr.add_argument("--max-idle-h", type=float); dr.add_argument("--max-tick-age-h", type=float)
    dr.add_argument("--anchors", help="an (off-box) copy of audit-anchors.log to verify against the DB"); dr.add_argument("--json", action="store_true")
    ab = sp.add_parser("ablate", help="plan a controlled lesson ablation (paired arms); run it with `work --experiment`")
    ab.add_argument("lessons", type=int, nargs="+"); ab.add_argument("--tasks", nargs="*"); ab.add_argument("--trials", type=int, default=3)
    ab.add_argument("--solver", default="beta"); ab.add_argument("--tag", default="ablation")
    a = ap.parse_args(argv)
    if a.cmd == "stop":
        core.STOP_FILE.touch()
        print(f"STOP set: {core.STOP_FILE} (delete it to resume)"); return
    if a.cmd in ("dashboard", "inspect", "doctor", "audit", "backup"):   # read-only: never connect() (it creates schema / migrates)
        from . import attribution, inspection
        path = getattr(a, "db", None) or os.environ.get("NEXUS_DB") or str(DB_PATH)
        if a.cmd == "audit":
            ok, n, bad = verify_audit(inspection.connect_ro(path))
            print(f"{n} entries; chain {'intact' if ok else f'BROKEN at seq {bad}'}")
            raise SystemExit(0 if ok else 1)
        if a.cmd == "backup":   # sqlite backup API from a mode=ro connection: the source is never written
            print(json.dumps(snapshot(inspection.connect_ro(path), a.dest))); return
        if a.cmd == "doctor":
            from . import doctor
            raise SystemExit(doctor.run(path, core.stop_files(), a.max_idle_h, a.max_tick_age_h, a.anchors, a.json))
        if a.cmd == "dashboard":
            from .dashboard import serve
            return serve(path, a.port, core.stop_files())
        ro = inspection.connect_ro(path)
        out = {"lessons": lambda: inspection.lessons(ro), "lesson": lambda: inspection.lesson_detail(ro, int(a.id)),
               "experiments": lambda: inspection.experiments(ro), "workload": lambda: inspection.workload(ro), "health": lambda: inspection.health(ro, core.stop_files()),
               "attribution": lambda: attribution.report(ro, a.experiment)}[a.what]()
        print(json.dumps(out, indent=1, default=lambda x: sorted(x) if isinstance(x, set) else str(x)))
        return
    c, pol = connect(), core.policy()
    if a.cmd in ("experiment", "work", "replicate"):   # make this worker visible to ticks (held until exit)
        _held = _worker_lock(Path(c.execute("PRAGMA database_list").fetchone()[2]), wait=True)  # noqa: F841

    if a.cmd == "init":
        _allowed(pol, a.model)
        for ident in ("alpha", "beta"):
            if not c.execute("SELECT 1 FROM identities WHERE id=?", (ident,)).fetchone():
                core.create_identity(c, ident, ident.title(), a.model)
        print("identities:", [dict(r) for r in c.execute("SELECT id, model FROM identities")])
    elif a.cmd == "identity":
        _allowed(pol, a.model)
        core.create_identity(c, a.id, a.id.title(), a.model)
    elif a.cmd == "experiment":
        exp_id = time.strftime("exp-%Y%m%d-%H%M%S") + (f"-{a.tag}" if a.tag else "")
        n = experiment.plan(c, exp_id, a.trials, a.protocol, a.families, a.learner, a.solver,
                            learn=not a.no_learn, include_learn_tasks=a.include_learn_tasks, conditions=a.conditions,
                            feedback=a.feedback, judge=a.judge, renders=a.renders)
        print(f"{exp_id}: {n} jobs queued", flush=True)
        experiment.work(c, pol, experiment=exp_id, log=lambda m: print(m, flush=True))
        rep = experiment.report(c, exp_id)
        print(json.dumps(rep, indent=1))
        cfg = {"model": core.identity(c, a.solver)["model"], "protocol": a.protocol, "trials": a.trials}
        for pid in file_proposals(c, rep, cfg, a.solver):
            print(f"proposal #{pid} filed; needs an independent replication, then a human decision")
    elif a.cmd == "work":
        experiment.work(c, pol, experiment=a.experiment, log=lambda m: print(m, flush=True))
    elif a.cmd == "unblock":
        print(core.unblock_model(c, a.model, actor="operator"), "jobs requeued")
    elif a.cmd == "report":
        print(json.dumps(experiment.report(c, a.exp_id), indent=1))
    elif a.cmd == "status":
        ok, n, bad = verify_audit(c)
        print("STOP switch:", "ON" if core.stopped() else "off")
        print("audit:", f"{n} entries, chain {'intact' if ok else f'BROKEN at seq {bad}'}")
        print("jobs:", {r[0]: r[1] for r in c.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state")})
        print("open circuits:", [dict(r) for r in c.execute("SELECT * FROM circuits")])
        print("identities:", [dict(r) for r in c.execute("SELECT id, model FROM identities")])
        print("credibility:", [dict(r) for r in c.execute("SELECT * FROM credibility")])
        print("memories:", {f"{r[0]}/{r[1]}": r[2] for r in c.execute("SELECT owner, domain, COUNT(*) FROM memories GROUP BY 1,2")})
        print("model evidence:", models.stats(c))
        print("proposals:", [dict(r) for r in c.execute("SELECT id, author, title, status FROM proposals")])
    elif a.cmd == "explain-recall":
        from .tasks import TASKS
        desc = TASKS[a.desc]["desc"] if a.desc in TASKS else a.desc
        for r in core.rank_lessons(c, a.identity, desc, experiment.BACKGROUND):
            print(f"#{r['id']:<4} {r['owner']:<7} {r['domain']:<14} score {r['score']:<6} {r['reason']}")
    elif a.cmd == "ablate":
        from . import attribution
        exp_id = time.strftime("abl-%Y%m%d-%H%M%S") + f"-{a.tag}"
        print(f"{exp_id}: {attribution.plan_ablation(c, exp_id, a.lessons, a.tasks, a.trials, a.solver)} jobs queued (not run)")
    elif a.cmd == "rebind":
        _allowed(pol, a.model)
        core.rebind_model(c, a.identity, a.model)
    elif a.cmd == "decide":
        core.decide_proposal(c, a.pid, a.status, actor=a.actor, note=a.note)
    elif a.cmd == "replicate":
        print(json.dumps(replicate(c, a.pid, a.solver, pol), indent=1))
    elif a.cmd == "tick":
        tick(c, pol, a.solver, a.max_calls, a.max_seconds, a.max_replications)


if __name__ == "__main__":
    main()
