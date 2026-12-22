"""SQLite store: one file, stdlib only. Audit log is append-only and hash-chained."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("NEXUS_DB", ROOT / "data" / "nexus.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS identities(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, model TEXT NOT NULL,
  profile TEXT NOT NULL DEFAULT '{}', created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS memories(
  id INTEGER PRIMARY KEY, owner TEXT NOT NULL,          -- identity id, or 'shared'
  domain TEXT NOT NULL, text TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '{}',
  verified INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(text, domain, content='memories', content_rowid='id');
CREATE TRIGGER IF NOT EXISTS mem_ai AFTER INSERT ON memories BEGIN
  INSERT INTO memories_fts(rowid, text, domain) VALUES (new.id, new.text, new.domain); END;
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'queued',                 -- queued|running|done|failed
  attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3,
  lease_until REAL, result TEXT, created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY, experiment TEXT NOT NULL, identity TEXT NOT NULL, task TEXT NOT NULL,
  condition TEXT NOT NULL, attempt INTEGER NOT NULL, passed INTEGER NOT NULL, model TEXT NOT NULL,
  tokens INTEGER NOT NULL DEFAULT 0, latency REAL NOT NULL DEFAULT 0, detail TEXT, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS credibility(
  identity TEXT NOT NULL, domain TEXT NOT NULL, passes INTEGER NOT NULL DEFAULT 0,
  fails INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(identity, domain));
CREATE TABLE IF NOT EXISTS proposals(
  id INTEGER PRIMARY KEY, author TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed', evidence TEXT NOT NULL DEFAULT '{}', created REAL NOT NULL);
CREATE INDEX IF NOT EXISTS jobs_state ON jobs(state, lease_until);
CREATE INDEX IF NOT EXISTS runs_experiment ON runs(experiment, task, condition);
CREATE TABLE IF NOT EXISTS circuits(model TEXT PRIMARY KEY, opened REAL NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  seq INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  data TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
"""


def connect(path: Path = None) -> sqlite3.Connection:
    p = Path(path or os.environ.get("NEXUS_DB") or DB_PATH)
    p.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(p, isolation_level=None, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(SCHEMA)
    # additive migrations, serialized: two processes opening an old DB at once must not both ALTER
    c.execute("BEGIN IMMEDIATE")
    try:
        if "status" not in {r[1] for r in c.execute("PRAGMA table_info(memories)")}:   # E8; old rows = active
            c.execute("ALTER TABLE memories ADD COLUMN status TEXT NOT NULL DEFAULT 'active'")   # active | stale | conflict
        # lease ownership (old rows keep NULL): only the token holder may commit a job's results
        if "lease_token" not in {r[1] for r in c.execute("PRAGMA table_info(jobs)")}:
            c.execute("ALTER TABLE jobs ADD COLUMN lease_token TEXT")
        if "job_id" not in {r[1] for r in c.execute("PRAGMA table_info(runs)")}:
            c.execute("ALTER TABLE runs ADD COLUMN job_id INTEGER")
        # a job's attempt is recorded once, whatever retries or reclaimed workers do (old rows: job_id NULL, exempt)
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS runs_job_attempt ON runs(job_id, attempt) WHERE job_id IS NOT NULL")
        c.execute("COMMIT")
    except BaseException:
        if c.in_transaction:
            c.execute("ROLLBACK")
        raise
    return c


def _h(prev: str, ts: float, actor: str, action: str, data: str) -> str:
    return hashlib.sha256(f"{prev}|{ts!r}|{actor}|{action}|{data}".encode()).hexdigest()


def audit(c: sqlite3.Connection, actor: str, action: str, **data) -> str:
    # read-last-hash + insert must be atomic across processes, or concurrent workers fork the chain
    own = not c.in_transaction
    if own:
        c.execute("BEGIN IMMEDIATE")
    try:
        row = c.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev, ts, d = (row["hash"] if row else "genesis"), time.time(), json.dumps(data, sort_keys=True, default=str)
        h = _h(prev, ts, actor, action, d)
        c.execute("INSERT INTO audit(ts,actor,action,data,prev,hash) VALUES(?,?,?,?,?,?)", (ts, actor, action, d, prev, h))
        if own:
            c.execute("COMMIT")
    except BaseException:
        if own and c.in_transaction:
            c.execute("ROLLBACK")
        raise
    return h


def verify_audit(c: sqlite3.Connection) -> tuple:
    """(ok, n_rows, first_bad_seq). Triggers stop casual edits; the chain catches edits made around them."""
    prev, n = "genesis", 0
    for r in c.execute("SELECT * FROM audit ORDER BY seq"):
        n += 1
        if r["prev"] != prev or _h(prev, r["ts"], r["actor"], r["action"], r["data"]) != r["hash"]:
            return False, n, r["seq"]
        prev = r["hash"]
    return True, n, None


def snapshot(c: sqlite3.Connection, dest) -> dict:
    """Consistent online copy (sqlite backup API; safe while workers write), published atomically:
    written to DEST.tmp, audit chain verified, switched out of WAL mode (so read-only users can open it
    without creating -shm), chmod 640, then renamed over DEST. A failed check leaves DEST untouched."""
    dest = Path(dest)
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.unlink(missing_ok=True)
    d = sqlite3.connect(tmp)
    try:
        c.backup(d)
        d.execute("PRAGMA journal_mode=DELETE")
        d.row_factory = sqlite3.Row
        ok, n, bad = verify_audit(d)
    finally:
        d.close()
    if not ok:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"snapshot audit chain broken at seq {bad}; {dest} not replaced")
    os.chmod(tmp, 0o640)
    os.replace(tmp, dest)
    return {"path": str(dest), "audit_entries": n}
