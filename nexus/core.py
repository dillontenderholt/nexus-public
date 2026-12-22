"""Identities, memory, credibility, jobs, proposals and operational controls."""
from __future__ import annotations

import json
import math
import os
import re
import socket
import sqlite3
import threading
import time
import uuid
from pathlib import Path

from .db import ROOT, audit

POLICY_PATH = ROOT / "policy.json"
STOP_FILE = Path(os.environ.get("NEXUS_STOP", ROOT / "STOP"))   # human kill switch: `touch STOP` halts every worker loop


def policy() -> dict:
    return json.loads(POLICY_PATH.read_text())


def stop_files() -> list:
    """The repo STOP file plus NEXUS_STOP_ALSO (os.pathsep-separated), e.g. a machine-wide stop file."""
    return [STOP_FILE] + [Path(x) for x in os.environ.get("NEXUS_STOP_ALSO", "").split(os.pathsep) if x]


def stop_hit(f) -> bool:
    """True if the STOP file exists, or if its absence cannot be confirmed: folder gone (unmounted share, removed sync
    dir) or unreadable (permission denied). The kill switch fails closed."""
    f = Path(f)
    try:
        f.stat()
        return True
    except FileNotFoundError:
        return not (f.parent.is_dir() and os.access(f.parent, os.X_OK))
    except OSError:
        return True


def stopped() -> bool:
    return any(stop_hit(f) for f in stop_files())


# ---- identities -------------------------------------------------------------
def create_identity(c, ident: str, name: str, model: str, **profile) -> None:
    now = time.time()
    c.execute("INSERT INTO identities VALUES(?,?,?,?,?,?)", (ident, name, model, json.dumps(profile), now, now))
    audit(c, "operator", "identity.create", id=ident, model=model)


def rebind_model(c, ident: str, model: str) -> None:
    """Swap the underlying model; memory, history and credibility stay keyed to the identity."""
    old = c.execute("SELECT model FROM identities WHERE id=?", (ident,)).fetchone()["model"]
    c.execute("UPDATE identities SET model=?, updated=? WHERE id=?", (model, time.time(), ident))
    audit(c, "operator", "identity.rebind", id=ident, old=old, new=model)


def identity(c, ident: str) -> dict:
    r = c.execute("SELECT * FROM identities WHERE id=?", (ident,)).fetchone()
    return {**dict(r), "profile": json.loads(r["profile"])}


# ---- memory -----------------------------------------------------------------
def remember(c, owner: str, domain: str, text: str, evidence: dict, verified: bool) -> int:
    cur = c.execute("INSERT INTO memories(owner,domain,text,evidence,verified,created) VALUES(?,?,?,?,?,?)",
                    (owner, domain, text, json.dumps(evidence), int(verified), time.time()))
    audit(c, owner, "memory.add", id=cur.lastrowid, domain=domain, verified=verified)
    return cur.lastrowid


def promote(c, mem_id: int, by: str) -> None:
    """Copy a verified individual memory into the shared pool. Unverified memories cannot be shared."""
    m = c.execute("SELECT * FROM memories WHERE id=?", (mem_id,)).fetchone()
    if not m["verified"]:
        raise PermissionError("only independently verified memories may enter shared knowledge")
    remember(c, "shared", m["domain"], m["text"], {**json.loads(m["evidence"]), "promoted_from": mem_id, "by": by}, True)


def recall(c, owner: str, query: str, k: int = 3, verified_only: bool = True, domain: str = None) -> list:
    """Own memories plus shared ones, ranked by FTS5 bm25, deduplicated by text (an owner's lesson and
    its shared copy count once). domain=None: global recall; domain=X: only lessons from domain X."""
    # each term quoted: an uppercase AND/OR/NOT/NEAR in a task text is a word, not an FTS5 operator
    terms = " OR ".join(f'"{t}"' for t in sorted(set(re.findall(r"[A-Za-z_]{3,}", query)))) or '""'
    sql = ("SELECT m.* FROM memories_fts f JOIN memories m ON m.id=f.rowid WHERE memories_fts MATCH ? "
           "AND m.owner IN (?, 'shared')" + (" AND m.verified=1" if verified_only else "")
           + (" AND m.domain=?" if domain else "") + " AND m.status='active' ORDER BY bm25(memories_fts), m.id")
    out, seen = [], set()
    for r in c.execute(sql, (terms, owner) + ((domain,) if domain else ())):
        if r["text"] not in seen:
            seen.add(r["text"]); out.append(dict(r))
        if len(out) == k:
            break
    return out


# ---- label-free lesson selection (E5 candidate) ---------------------------------
# Words every task description shares; they carry no signal about which convention applies.
_STOP = set("str int bool list float dict none true false return returns the and for with from into this that are its any each all".split())
# Separator signature of an explicit format: '15.01.2024' / 'DD.MM.YYYY' / '%d.%m.%Y' -> '..'; '1.234,56' -> '.,'.
_SHAPES = (r"\b\d+(?:(?:[./:,-]\d+){2,}|[./:,]\d+)",   # a lone 'N-M' is a range ('1-12'), not a format
           r"\b[YMDHS]{2,4}(?:[./:-][YMDHS]{2,4})+\b", r"%[a-zA-Z](?:[./:, -]%[a-zA-Z])+")


def _words(s: str) -> set:
    """Content words plus adjacent pairs: 'date format' names a convention better than 'date' and 'format' apart."""
    ws = [w.lower() for w in re.findall(r"[A-Za-z]{3,}", s) if w.lower() not in _STOP]
    return set(ws) | {a + " " + b for a, b in zip(ws, ws[1:])}


def _shapes(s: str) -> set:
    return {"".join(re.findall(r"[./:, -]", m)) for p in _SHAPES for m in re.findall(p, s)}


def format_conflict(task_desc: str, lesson_text: str) -> bool:
    """The format-conflict veto (frozen with selector S; used by E9 JV): True iff the task states explicit
    format shapes, the lesson shows shapes, and the two sets are disjoint (the task's own spec wins)."""
    ts, ls = _shapes(task_desc), _shapes(lesson_text)
    return bool(ts and ls and not ts & ls)


def rank_lessons(c, owner: str, desc: str, background=(), floor: float = 0.05, ratio: float = 0.8, exclude=()) -> list:
    """Every verified memory visible to `owner`, scored against a task description without its family label.
    Score: cosine of content words between the task and the task the lesson was verified on, words weighted
    by rarity across distinct documents: lesson origins, this task, and `background` (unlabeled task descriptions
    the system has seen). The background keeps the scale stable when the lessons all share one origin.
    Kept iff score >= floor, score >= ratio * best score, and no format conflict: when the task states an
    explicit format and the lesson demonstrates only different ones, the task's own spec wins (E3/E4 harm mechanism).
    shortcut: scans all verified memories in Python; add an FTS prefilter past ~10k memories."""
    rows, seen, ts = [], set(), _shapes(desc)
    for m in c.execute("SELECT * FROM memories WHERE owner IN (?, 'shared') AND verified=1 AND status='active' ORDER BY id", (owner,)):
        if m["text"] not in seen and m["id"] not in exclude:
            seen.add(m["text"])
            origin = re.search(r"Task `(.+?)`", m["text"])
            rows.append({**dict(m), "words": _words(origin.group(1) if origin else m["text"]), "shapes": sorted(_shapes(m["text"]))})
    tw = _words(desc)
    docs = {frozenset(d) for d in [tw] + [r["words"] for r in rows] + [_words(b) for b in background]}
    df = {}
    for d in docs:
        for w in d:
            df[w] = df.get(w, 0) + 1
    idf = lambda w: math.log((len(docs) + 1) / (df[w] + 0.5))   # template words ('project', 'format') count little
    norm = lambda ws: math.sqrt(sum(idf(w) ** 2 for w in ws))
    for r in rows:
        lw = r.pop("words")
        r["score"] = round(sum(idf(w) ** 2 for w in tw & lw) / (norm(tw) * norm(lw)), 3) if tw and lw else 0.0
    best = max((r["score"] for r in rows), default=0)
    for r in rows:
        r["reason"] = ("below floor" if r["score"] < floor else "weaker than best match" if r["score"] < ratio * best
                       else f"format conflict: task {sorted(ts)} vs lesson {r['shapes']}" if format_conflict(desc, r["text"])
                       else "kept")
    return sorted(rows, key=lambda r: (-r["score"], r["id"]))


def select_lessons(c, owner: str, desc: str, k: int = 3, background=(), exclude=()) -> list:
    return [r for r in rank_lessons(c, owner, desc, background, exclude=exclude) if r["reason"] == "kept"][:k]


# ---- credibility (evidence-only; never a function of agreement) ---------------
def credit(c, ident: str, domain: str, passed: bool) -> None:
    c.execute("INSERT INTO credibility(identity,domain) VALUES(?,?) ON CONFLICT DO NOTHING", (ident, domain))
    c.execute(f"UPDATE credibility SET {'passes' if passed else 'fails'} = {'passes' if passed else 'fails'} + 1 "
              "WHERE identity=? AND domain=?", (ident, domain))


def credibility(c, ident: str, domain: str) -> float:
    r = c.execute("SELECT passes,fails FROM credibility WHERE identity=? AND domain=?", (ident, domain)).fetchone()
    p, f = (r["passes"], r["fails"]) if r else (0, 0)
    return (p + 1) / (p + f + 2)   # Beta(1,1) posterior mean


# ---- jobs: persistent, lease-based, restart-safe -------------------------------
def enqueue(c, kind: str, payload: dict, max_attempts: int = 3) -> int:
    now = time.time()
    return c.execute("INSERT INTO jobs(kind,payload,max_attempts,created,updated) VALUES(?,?,?,?,?)",
                     (kind, json.dumps(payload), max_attempts, now, now)).lastrowid


WORKER = f"{socket.gethostname()}:{os.getpid()}"


class Stopped(Exception):
    """A STOP file appeared mid-job (or quiet hours began): requeue without spending an attempt."""


no_calls_after = None   # wall clock; set by work() from its budget (tick quiet hours). Process-wide: one worker per process.


def call_guard() -> None:
    """Called right before every model call (solver and judge)."""
    if no_calls_after is not None and time.time() >= no_calls_after:
        raise Stopped("quiet hours began; no model call started")


def call_timeout(default: float = 300.0) -> float:
    """Per-try provider timeout. ai-infra's Ollama adapter tries twice (plus a 1 s pause), so with a quiet-hours cutoff
    each try gets half the time left: a call that hangs mid-way still ends before quiet hours begin.
    If ai-infra's retry count changes, this bound breaks (it assumes 2 POSTs per call)."""
    if no_calls_after is None:
        return default
    return max(1.0, min(default, (no_calls_after - time.time() - 2) / 2))


def cut_off_by_quiet_hours(slack: float = 5.0) -> bool:
    # A genuine provider error in the last `slack` seconds is also classed as a cutoff: a requeue, nothing blamed. Harmless.
    return no_calls_after is not None and time.time() >= no_calls_after - slack


class LeaseLost(Exception):
    """This worker no longer owns its job (lease reclaimed or deadline passed): stop and record nothing."""


JUDGE_CALLS = 3   # sel:L / sel:HY ask the judge model about at most k=3 lessons per job


def job_cost(p: dict, judge: bool = True) -> int:
    """Upper bound on model calls a job can make: its attempts plus judge calls. Budgets charge this, not actuals,
    so a budget is never exceeded. judge=False: attempts only (work/experiment semantics E9c/E10 are registered under)."""
    return p.get("attempts", 1) + (JUDGE_CALLS if judge and p.get("judge") else 0)


class Budget:
    """Model-call and wall-clock limits shared by every work() call of one run (a tick spans the queue and all
    replications). A job is started only if its worst-case cost fits; once the deadline passes no new job starts,
    so a run overruns by at most one job (itself bounded by NEXUS_JOB_DEADLINE_S). Wall clock, not monotonic:
    macOS monotonic time stops while the machine sleeps. no_calls_after (wall clock, set by tick for quiet hours) is
    a hard stop: work() also enforces it before every model call (call_guard), not only before claims."""

    def __init__(self, calls: int, seconds: float = None, count_judge: bool = True):
        self.count_judge = count_judge
        self.calls, self.used, self.jobs, self.reason, self.audited = calls, 0, 0, None, False
        self.deadline = time.time() + seconds if seconds is not None else None
        self.no_calls_after = None

    def allows(self, cost: int) -> bool:
        if self.no_calls_after is not None and time.time() >= self.no_calls_after:
            self.reason = "quiet hours"
        elif self.deadline is not None and time.time() >= self.deadline:
            self.reason = "time"
        elif self.used + cost > self.calls:
            self.reason = "calls"
        return self.reason is None

    def charge(self, cost: int) -> None:
        self.used += cost; self.jobs += 1


def lease_seconds(lease_s: float = None) -> float:
    return float(os.environ.get("NEXUS_LEASE_S", 600)) if lease_s is None else lease_s


def claim(c, lease_s: float = None, experiment: str = None, worker: str = None):
    """Atomically take the next queued job, or a running one whose lease expired (crashed or hung worker).
    experiment=X: only that experiment's jobs (a session never drains another session's queue).
    Each claim gets a fresh lease_token; only the token holder can commit the job's results (commit_job).
    Expired running jobs with no attempts left are reaped to 'failed' (otherwise they stay 'running' forever)."""
    now, lease_s, worker = time.time(), lease_seconds(lease_s), worker or WORKER
    c.execute("BEGIN IMMEDIATE")
    try:
        for r in c.execute("SELECT id, lease_token FROM jobs WHERE state='running' AND lease_until<? AND attempts>=max_attempts "
                           "AND (? IS NULL OR json_extract(payload, '$.experiment')=?)", (now, experiment, experiment)).fetchall():
            c.execute("UPDATE jobs SET state='failed', lease_until=NULL, lease_token=NULL, updated=?, "
                      "result=json_object('error', 'abandoned: lease expired with no attempts left') WHERE id=?", (now, r["id"]))
            audit(c, worker, "job.abandoned", job=r["id"], lost_token=r["lease_token"])
        r = c.execute("SELECT * FROM jobs WHERE (state='queued' OR (state='running' AND lease_until<?)) "
                      "AND attempts<max_attempts AND (? IS NULL OR json_extract(payload, '$.experiment')=?) ORDER BY id LIMIT 1",
                      (now, experiment, experiment)).fetchone()
        token = uuid.uuid4().hex
        if r:
            if r["state"] == "running":     # expired lease: the previous holder crashed, hung or lost the DB
                audit(c, worker, "job.lease_reclaimed", job=r["id"], lost_token=r["lease_token"],
                      expired_s_ago=round(now - r["lease_until"], 1), attempt=r["attempts"] + 1)
            c.execute("UPDATE jobs SET state='running', attempts=attempts+1, lease_until=?, lease_token=?, updated=? WHERE id=?",
                      (now + lease_s, token, now, r["id"]))
        c.execute("COMMIT")
    except BaseException:
        if c.in_transaction:
            c.execute("ROLLBACK")
        raise
    return {**dict(r), "lease_token": token, "attempts": r["attempts"] + 1, "worker": worker} if r else None


def renew(c, job_id: int, token: str, lease_s: float = None, attempt: int = None) -> bool:
    """Extend the lease; False means this worker no longer owns the job. `attempt` (the claimed attempt number)
    also catches a reclaim by an older NEXUS version, which increments attempts but never changes the token."""
    return c.execute("UPDATE jobs SET lease_until=? WHERE id=? AND lease_token=? AND state='running' AND (? IS NULL OR attempts=?)",
                     (time.time() + lease_seconds(lease_s), job_id, token, attempt, attempt)).rowcount == 1


class Heartbeat:
    """Renews a job's lease from a background thread (own connection) while a slow model call runs.
    Stops renewing after `deadline_s` (NEXUS_JOB_DEADLINE_S, default 1800): a hung provider then loses the
    lease and the job is reclaimed instead of being held forever. `lost` turns True once renewal fails."""

    def __init__(self, c, job: dict, lease_s: float = None, deadline_s: float = None):
        self.path = c.execute("PRAGMA database_list").fetchone()[2]
        self.job, self.lease_s = job, lease_seconds(lease_s)
        self.deadline = time.time() + float(os.environ.get("NEXUS_JOB_DEADLINE_S", 1800) if deadline_s is None else deadline_s)
        self.lost, self._stop = False, threading.Event()

    def _run(self):
        expires = time.time() + self.lease_s          # what the claim (or last successful renewal) guaranteed
        hc = None
        try:
            hc = sqlite3.connect(self.path, isolation_level=None, timeout=30)
            while not self._stop.wait(self.lease_s / 3):
                if time.time() > self.deadline:
                    break
                try:
                    if not renew(hc, self.job["id"], self.job["lease_token"], self.lease_s, self.job.get("attempts")):
                        break                         # someone else owns it now
                    expires = time.time() + self.lease_s
                except sqlite3.Error:                 # e.g. locked past the busy timeout: retry next beat
                    if time.time() > expires:
                        break                         # the lease ran out meanwhile
        finally:
            if not self._stop.is_set():
                self.lost = True                      # any exit before __exit__ (deadline, lost, crash) = lost
            if hc is not None:
                hc.close()

    def __enter__(self):
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._t.join()


def commit_job(c, job: dict, ok: bool, result: dict, write=None, final: bool = False) -> bool:
    """The one place a job's outcome is recorded: `write(c)` (runs, credibility, lessons, audit) and the job's
    new state commit in a single transaction, and only if `job` still holds its lease token. A worker whose
    lease was reclaimed gets False, its results are discarded, and the loss is audited. final=True: no retry."""
    c.execute("BEGIN IMMEDIATE")
    try:
        j = c.execute("SELECT state, lease_token, attempts, max_attempts FROM jobs WHERE id=?", (job["id"],)).fetchone()
        if j is None or j["state"] != "running" or j["lease_token"] != job["lease_token"] or j["attempts"] != job["attempts"]:
            c.execute("ROLLBACK")
            audit(c, job.get("worker", WORKER), "job.lease_lost", job=job["id"], token=job["lease_token"],
                  now_state=j["state"] if j else None, discarded="results" if ok else "failure")
            return False
        if write:
            write(c)
        state = "done" if ok else ("failed" if final or j["attempts"] >= j["max_attempts"] else "queued")
        c.execute("UPDATE jobs SET state=?, result=?, lease_until=NULL, lease_token=NULL, updated=?"
                  + (", attempts=max_attempts" if final else "") + " WHERE id=?",
                  (state, json.dumps(result, default=str), time.time(), job["id"]))
        c.execute("COMMIT")
        return True
    except BaseException:
        if c.in_transaction:
            c.execute("ROLLBACK")
        raise


def finish(c, job_id: int, ok: bool, result: dict) -> None:
    """Unowned finish (operator tools, tests). Workers use commit_job."""
    j = c.execute("SELECT attempts,max_attempts FROM jobs WHERE id=?", (job_id,)).fetchone()
    state = "done" if ok else ("failed" if j["attempts"] >= j["max_attempts"] else "queued")
    c.execute("UPDATE jobs SET state=?, result=?, lease_until=NULL, lease_token=NULL, updated=? WHERE id=?",
              (state, json.dumps(result, default=str), time.time(), job_id))


USES_MODEL = ("(json_extract(payload,'$.identity') IN (SELECT id FROM identities WHERE model=?) "
              "OR json_extract(payload,'$.judge')=?)")


def block_model(c, alias: str, reason: str) -> int:
    """Circuit breaker: park (not fail) every queued job whose identity runs on `alias` or whose judge is `alias`."""
    n = c.execute("UPDATE jobs SET state='blocked', updated=? WHERE state='queued' AND " + USES_MODEL, (time.time(), alias, alias)).rowcount
    c.execute("INSERT OR REPLACE INTO circuits VALUES(?,?,?)", (alias, time.time(), reason[:300]))
    audit(c, "circuit-breaker", "provider.blocked", model=alias, jobs=n, reason=reason[:300])
    return n


def half_open(c, cooldown_s: float = None, actor: str = "tick") -> list:
    """Unattended recovery: circuits open longer than the cooldown (NEXUS_CIRCUIT_COOLDOWN_S, default 3600 s) are
    closed and their jobs requeued. If the provider is still down, circuit_threshold failures re-open it,
    so a dead provider costs at most that many failed calls per cooldown."""
    cooldown_s = float(os.environ.get("NEXUS_CIRCUIT_COOLDOWN_S", 3600)) if cooldown_s is None else cooldown_s
    out = []
    for r in c.execute("SELECT model FROM circuits WHERE opened < ?", (time.time() - cooldown_s,)).fetchall():
        audit(c, actor, "provider.half_open", model=r["model"], cooldown_s=cooldown_s)
        out.append((r["model"], unblock_model(c, r["model"], actor)))
    return out


def open_circuits(c) -> set:
    return {r[0] for r in c.execute("SELECT model FROM circuits")}


def unblock_model(c, alias: str, actor: str) -> int:
    # a job whose other model (solver or judge) still has an open circuit stays parked until that one closes too
    n = c.execute("UPDATE jobs SET state='queued', attempts=0, lease_until=NULL, updated=? WHERE state='blocked' AND " + USES_MODEL +
                  " AND NOT EXISTS (SELECT 1 FROM circuits k WHERE k.model != ? AND (k.model = json_extract(payload,'$.judge') OR "
                  "k.model IN (SELECT model FROM identities WHERE id = json_extract(payload,'$.identity'))))",
                  (time.time(), alias, alias, alias)).rowcount
    c.execute("DELETE FROM circuits WHERE model=?", (alias,))
    audit(c, actor, "provider.unblocked", model=alias, jobs=n)
    return n


def fail_now(c, job_id: int, result: dict) -> None:
    """Non-retryable failure, unowned (operator tools, tests). Workers use commit_job(..., final=True)."""
    c.execute("UPDATE jobs SET state='failed', attempts=max_attempts, result=?, lease_until=NULL, lease_token=NULL, updated=? WHERE id=?",
              (json.dumps(result, default=str), time.time(), job_id))


# ---- improvement proposals --------------------------------------------------------
def propose(c, author: str, title: str, body: str, evidence: dict) -> int:
    pid = c.execute("INSERT INTO proposals(author,title,body,evidence,created) VALUES(?,?,?,?,?)",
                    (author, title, body, json.dumps(evidence), time.time())).lastrowid
    audit(c, author, "proposal.create", id=pid, title=title)
    return pid


def decide_proposal(c, pid: int, status: str, actor: str, note: str = "") -> None:
    """Integration decisions are a human/governance action, never the proposer's."""
    if status not in ("accepted", "rejected"):
        raise ValueError(status)
    row = c.execute("SELECT author, evidence FROM proposals WHERE id=?", (pid,)).fetchone()
    if row["author"] == actor:
        raise PermissionError("a proposer cannot approve its own proposal")
    reps = json.loads(row["evidence"]).get("replications", [])
    if status == "accepted" and not any(r.get("reproduced") for r in reps) and not note.startswith("OVERRIDE"):
        raise PermissionError("acceptance needs an independent replication that reproduced the effect (or a note starting OVERRIDE)")
    c.execute("UPDATE proposals SET status=?, evidence=json_set(evidence, '$.decision', json(?)) WHERE id=?",
              (status, json.dumps({"by": actor, "note": note, "ts": time.time()}), pid))
    audit(c, actor, "proposal." + status, id=pid, note=note)
