"""`nexus doctor`: one read-only health verdict for unattended operation, with an exit code an alerting
hook can use (0 ok, 1 warning, 2 critical). Wire it to a notifier or a dead-man check; it never changes anything."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from .core import stop_hit
from .db import verify_audit
from .inspection import connect_ro


def check_anchors(c, anchors_file, db_name: str = None) -> list:
    """Every `seq=N hash=H` line of an (off-box) anchor log must still match the audit row N: a rewritten chain,
    even a self-consistent one, cannot reproduce hashes recorded elsewhere earlier."""
    bad, n = [], 0
    for line in Path(anchors_file).read_text().splitlines():
        m = re.search(r"seq=(\d+) hash=([0-9a-f]{64})", line)
        tag = re.search(r" db=(\S+)", line)
        # untagged (pre-tag) lines name no db: in a shared folder they would falsely alarm every other db, so with a
        # db_name they are skipped and only tagged lines count
        if not m or (db_name and (tag is None or tag.group(1) != db_name)):
            continue
        n += 1
        row = c.execute("SELECT hash FROM audit WHERE seq=?", (int(m.group(1)),)).fetchone()
        if row is None or row[0] != m.group(2):
            bad.append(int(m.group(1)))
    if not n and db_name:   # e.g. restored under another file name: say so rather than pass with nothing checked
        return [("warning", "anchors_unchecked", f"no anchor lines tagged db={db_name} in {anchors_file} (untagged pre-tag lines are not checked); restore under the original file name")]
    return [("critical", "anchor_mismatch", f"{len(bad)} of {n} anchors no longer match the audit log (first seq {bad[0]}): "
             "possible rewrite; compare with backups")] if bad else []


def problems(c, stop_files=(), lease_s: float = 600, max_idle_h: float = None, now: float = None,
             max_tick_age_h: float = None, anchors_file=None, db_name: str = None) -> list:
    """[(severity, code, message)]. max_idle_h: queued work exists but nothing was audited for this long.
    max_tick_age_h: <db dir>/tick-last-ok must be at most this old (set it to fit the timer's active hours)."""
    now, out = now or time.time(), []
    ok, n, bad = verify_audit(c)
    if not ok:
        out.append(("critical", "audit_broken", f"audit chain broken at seq {bad}; tick refuses to run until a human investigates"))
    for f in stop_files:
        if f and Path(f).exists():
            out.append(("warning", "stopped", f"STOP file present: {f} (all work halted on purpose?)"))
        elif f and stop_hit(f):
            out.append(("critical", "stop_unreachable", f"STOP folder missing or unreadable: {Path(f).parent} (kill switch unreachable; work halted until it returns)"))
    jobs = {r[0]: r[1] for r in c.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state")}
    stuck = c.execute("SELECT COUNT(*) FROM jobs WHERE state='running' AND lease_until < ?", (now - lease_s,)).fetchone()[0]
    if stuck:
        out.append(("warning", "expired_leases", f"{stuck} running job(s) with leases expired over {lease_s:.0f}s ago (next claim recovers them)"))
    for r in c.execute("SELECT model, opened, reason FROM circuits"):
        out.append(("critical" if now - r["opened"] > 6 * 3600 else "warning", "circuit_open",
                    f"circuit open for {r['model']} for {(now - r['opened']) / 3600:.1f} h: {r['reason'][:120]}"))
    if jobs.get("blocked"):
        out.append(("warning", "blocked_jobs", f"{jobs['blocked']} job(s) parked as blocked"))
    failed = c.execute("SELECT COUNT(*) FROM jobs WHERE state='failed' AND updated > ?", (now - 86400,)).fetchone()[0]
    if failed:
        out.append(("warning", "recent_failures", f"{failed} job(s) failed permanently in the last 24 h"))
    last = c.execute("SELECT MAX(ts) FROM audit").fetchone()[0]
    if max_idle_h and jobs.get("queued") and (last is None or now - last > max_idle_h * 3600):
        out.append(("critical", "stalled", f"{jobs['queued']} queued job(s) but no activity for "
                    f"{'ever' if last is None else f'{(now - last) / 3600:.1f} h'} (is the timer running?)"))
    if max_tick_age_h is not None:
        db = Path(c.execute("PRAGMA database_list").fetchone()[2])
        last = db.parent / "tick-last-ok"
        age = (now - last.stat().st_mtime) / 3600 if last.exists() else None
        if age is None or age > max_tick_age_h:
            out.append(("critical", "tick_stale", "no successful tick recorded" if age is None else
                        f"last successful tick {age:.1f} h ago (limit {max_tick_age_h} h)"))
    t = c.execute("SELECT ts, action FROM audit WHERE action IN ('tick.started','tick.finished') ORDER BY seq DESC LIMIT 1").fetchone()
    if t and t["action"] == "tick.started" and now - t["ts"] > 2 * 3600:   # > tick time budget + one job deadline
        out.append(("warning", "tick_interrupted", f"last tick started {(now - t['ts']) / 3600:.1f} h ago and never finished "
                    "(crash, kill or sleep); the next tick continues its work"))
    if anchors_file:
        out += check_anchors(c, anchors_file, db_name)
    return out


def run(path, stop_files=(), max_idle_h: float = None, max_tick_age_h: float = None, anchors=None, as_json: bool = False) -> int:
    try:
        c = connect_ro(path)
        ps = problems(c, stop_files, max_idle_h=max_idle_h, max_tick_age_h=max_tick_age_h, anchors_file=anchors, db_name=Path(path).name)
    except Exception as e:  # noqa: BLE001 - an unreadable database is itself the most critical finding
        ps = [("critical", "unreadable", f"{path}: {e!r}")]
    code = 2 if any(p[0] == "critical" for p in ps) else 1 if ps else 0
    if as_json:
        print(json.dumps({"status": ["ok", "warning", "critical"][code], "problems": [dict(zip(("severity", "code", "message"), p)) for p in ps]}))
    else:
        print("NEXUS:", ["ok", "WARNING", "CRITICAL"][code])
        for p in ps:
            print(f"  [{p[0]}] {p[2]}")
    return code
