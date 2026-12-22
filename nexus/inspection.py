"""Read-only inspection of knowledge, experiments and system health. Used by `nexus inspect` and the dashboard.

Everything here opens the database with mode=ro (no schema creation, migration or audit write), so it is safe
against a database a running experiment is writing. Older databases without the E8 `status` column read as active."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from . import attribution
from .core import stop_hit
from .db import verify_audit


def connect_ro(path) -> sqlite3.Connection:
    if not Path(path).exists():
        raise FileNotFoundError(path)
    c = sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True, timeout=30)
    c.row_factory = sqlite3.Row
    return c


def _status(c) -> str:
    cols = {r[1] for r in c.execute("PRAGMA table_info(memories)")}
    return "m.status" if "status" in cols else "'active'"


def _origin(m) -> str:
    ev = json.loads(m["evidence"] or "{}")
    if ev.get("task"):
        return ev["task"]
    import re
    t = re.search(r"Task `(\w+)\(", m["text"])
    return t.group(1) if t else "?"


def usage(c) -> dict:
    """{memory id: {"shown": n, "passed": n, "experiments": set}} over first attempts.
    shortcut: scans runs.detail JSON; add a run_memories link table if runs grow past ~1M."""
    out = {}
    for r in c.execute("SELECT r.experiment, r.passed, j.value AS mid FROM runs r, json_each(r.detail, '$.memories') j "
                       "WHERE r.attempt=1 AND r.condition != 'learn'"):
        u = out.setdefault(r["mid"], {"shown": 0, "passed": 0, "experiments": set()})
        u["shown"] += 1; u["passed"] += r["passed"]; u["experiments"].add(r["experiment"])
    return out


def lessons(c) -> list:
    """Every memory with ownership, origin, status and detected issues (kept facts only; no judgement on content)."""
    rows = [dict(r, status_=r["st"]) for r in c.execute(f"SELECT m.*, {_status(c)} AS st FROM memories m ORDER BY m.id")]
    use, by_id = usage(c), {r["id"]: r for r in rows}
    copies = {}
    for r in rows:
        src = json.loads(r["evidence"] or "{}").get("promoted_from")
        if src is not None:
            copies.setdefault(src, []).append(r["id"])
    active_by_origin = {}
    for r in rows:
        r["origin"] = _origin(r)
        if r["owner"] == "shared" and r["verified"] and r["status_"] == "active":
            active_by_origin.setdefault((r["domain"], r["origin"]), []).append(r["id"])
    for r in rows:
        ev = json.loads(r["evidence"] or "{}")
        u = use.get(r["id"], {"shown": 0, "passed": 0, "experiments": set()})
        issues = []
        if not r["verified"]:
            issues.append("unverified")
        if r["status_"] != "active":
            issues.append(r["status_"])
        same = active_by_origin.get((r["domain"], r["origin"]), [])
        if r["id"] in same and len(same) > 1:
            issues.append(f"redundant: {len(same)} active shared lessons from {r['origin']}")
        if "promoted_from" in ev and ev["promoted_from"] not in by_id:
            issues.append("source missing")
        r.update(status=r.pop("status_"), shared_as=copies.get(r["id"], []), promoted_from=ev.get("promoted_from"),
                 experiment=ev.get("experiment"), shown=u["shown"], passed_when_shown=u["passed"],
                 used_in=sorted(u["experiments"]), issues=issues)
        r.pop("st", None)
    return rows


def lesson_detail(c, mid: int) -> dict:
    les = next((r for r in lessons(c) if r["id"] == mid), None)
    if les is None:
        raise KeyError(mid)
    family = [mid] + les["shared_as"] + ([les["promoted_from"]] if les["promoted_from"] else [])
    history = []
    for a in c.execute("SELECT seq, ts, actor, action, data FROM audit WHERE action LIKE 'memory.%' OR action='integrity.conflict' ORDER BY seq"):
        d = json.loads(a["data"])
        if d.get("id") in family or any(i in family for i in d.get("lessons", [])):
            history.append({**dict(a), "data": d})
    decisions = []                                   # selector traces that mention this lesson (why kept or excluded)
    for r in c.execute("SELECT experiment, task, condition, passed, detail FROM runs WHERE attempt=1 AND detail LIKE '%recall_trace%'"):
        for i, score, reason in json.loads(r["detail"]).get("recall_trace", []):
            if i == mid:
                decisions.append({"experiment": r["experiment"], "task": r["task"], "score": score, "reason": reason, "passed": r["passed"]})
    att = attribution.report(c, lessons=[mid])[mid]
    return {**les, "evidence": json.loads(les["evidence"] or "{}"), "history": history, "recall_decisions": decisions, "attribution": att}


def knowledge_health(c) -> dict:
    ls = lessons(c)
    count = lambda pred: sum(1 for x in ls if pred(x))
    return {"memories": len(ls), "verified_active": count(lambda x: x["verified"] and x["status"] == "active"),
            "unverified": count(lambda x: not x["verified"]), "stale": count(lambda x: x["status"] == "stale"),
            "conflict": count(lambda x: x["status"] == "conflict"),
            "redundant": count(lambda x: any(i.startswith("redundant") for i in x["issues"])),
            "never_shown": count(lambda x: x["verified"] and x["shown"] == 0),
            "domains": sorted({x["domain"] for x in ls})}


def experiments(c) -> list:
    """Progress, failures and model usage per experiment, from the job queue and the runs table."""
    exps = {}
    for r in c.execute("SELECT json_extract(payload, '$.experiment') AS e, state, COUNT(*) AS n, SUM(attempts) AS att, "
                       "MIN(created) AS t0, MAX(updated) AS t1 FROM jobs GROUP BY 1, 2"):
        x = exps.setdefault(r["e"] or "(none)", {"jobs": {}, "attempts": 0, "started": r["t0"], "updated": r["t1"]})
        x["jobs"][r["state"]] = r["n"]; x["attempts"] += r["att"] or 0
        x["started"], x["updated"] = min(x["started"], r["t0"]), max(x["updated"], r["t1"])
    for r in c.execute("SELECT experiment AS e, model, COUNT(*) AS calls, SUM(tokens) AS tokens, AVG(latency) AS lat, "
                       "SUM(passed) AS passed, MAX(created) AS t1 FROM runs GROUP BY 1, 2"):
        x = exps.setdefault(r["e"], {"jobs": {}, "attempts": 0, "started": None, "updated": r["t1"]})
        x.setdefault("models", {})[r["model"]] = {"calls": r["calls"], "tokens": r["tokens"], "mean_latency_s": round(r["lat"] or 0, 2),
                                                 "passed": r["passed"]}
    for e, x in exps.items():
        total = sum(x["jobs"].values())
        x["progress"] = f"{x['jobs'].get('done', 0)}/{total}" if total else "no queue"
        x["errors"] = [json.loads(r[0]).get("error") or json.loads(r[0]).get("blocked") for r in c.execute(
            "SELECT result FROM jobs WHERE json_extract(payload, '$.experiment')=? AND state IN ('failed','blocked','queued') "
            "AND result IS NOT NULL ORDER BY updated DESC LIMIT 3", (e,))]
        x["conditions"] = {r[0]: f"{r[1]}/{r[2]}" for r in c.execute(
            "SELECT condition, SUM(passed), COUNT(*) FROM runs WHERE experiment=? AND attempt=1 GROUP BY 1", (e,))}
    return sorted(({"id": e, **x} for e, x in exps.items()), key=lambda x: -(x["updated"] or 0))


def health(c, stop_files=()) -> dict:
    ok, n, bad = verify_audit(c)   # shortcut: O(audit rows) per call; cache by last seq if the log passes ~1M rows
    return {"audit": {"intact": ok, "entries": n, "first_bad_seq": bad},
            "stop_switch": any(stop_hit(f) for f in ([stop_files] if isinstance(stop_files, (str, Path)) else stop_files or ())),
            "jobs": {r[0]: r[1] for r in c.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state")},
            "open_circuits": [dict(r) for r in c.execute("SELECT * FROM circuits")],
            "identities": [dict(r) for r in c.execute("SELECT id, name, model, updated FROM identities ORDER BY id")],
            "credibility": [dict(r) for r in c.execute("SELECT * FROM credibility ORDER BY identity, domain")],
            "proposals": [dict(r) for r in c.execute("SELECT id, author, title, status FROM proposals ORDER BY id")]}


def workload(c, now: float = None) -> dict:
    """What is left to run and what it may cost, what was actually used, what recent ticks charged, what went wrong.
    `estimate` is a worst-case bound, not a forecast: every attempt of every job plus judge calls (core.job_cost),
    seconds = those calls x the mean measured latency of the last 500 runs. `measured_24h` counts calls that
    happened: solver attempts (runs) and judge calls (runs.detail.judge_calls, once per job). Provider calls that
    failed leave no run, so they appear only under errors and in ticks' calls_charged."""
    import time
    from .core import job_cost
    now = now or time.time()
    lat = c.execute("SELECT AVG(latency) FROM (SELECT latency FROM runs ORDER BY id DESC LIMIT 500)").fetchone()[0] or 0
    left = {}
    for r in c.execute("SELECT state, payload FROM jobs WHERE state IN ('queued','running','blocked')"):
        p = json.loads(r["payload"])
        x = left.setdefault(p.get("experiment") or "(none)", {"queued": 0, "running": 0, "blocked": 0, "max_calls": 0})
        x[r["state"]] += 1; x["max_calls"] += job_cost(p)
    ticks = []
    for r in c.execute("SELECT ts, action, data FROM audit WHERE action IN ('tick.started','tick.finished') ORDER BY seq DESC LIMIT 40"):
        d = json.loads(r["data"])
        if r["action"] == "tick.finished":
            ticks.append({"started": None, "finished": r["ts"], **d})
        elif ticks and ticks[-1]["started"] is None and ticks[-1]["finished"] is not None:
            ticks[-1]["started"], ticks[-1]["limits"] = r["ts"], d.get("limits")
        else:   # a start with no finish after it: interrupted (or still running)
            ticks.append({"started": r["ts"], "finished": None, "limits": d.get("limits"), "interrupted_or_running": True})
    lim = next((t["limits"] for t in ticks if t.get("limits")), None)
    calls = sum(x["max_calls"] for x in left.values())
    errors = {}
    for r in c.execute("SELECT result FROM jobs WHERE state IN ('failed','blocked') AND updated > ? AND result IS NOT NULL", (now - 86400,)):
        d = json.loads(r[0]); msg = str(d.get("error") or d.get("blocked") or d)[:100]
        errors[msg] = errors.get(msg, 0) + 1
    used = c.execute("SELECT COUNT(*), COALESCE(SUM(tokens),0), COALESCE(SUM(latency),0) FROM runs WHERE created > ?", (now - 86400,)).fetchone()
    judged = c.execute("SELECT COALESCE(SUM(j),0) FROM (SELECT MAX(json_extract(detail,'$.judge_calls')) j FROM runs "
                       "WHERE created > ? GROUP BY COALESCE(job_id, -id))", (now - 86400,)).fetchone()[0]   # logged on every attempt's row
    charged = sum(t.get("calls_charged") or 0 for t in ticks if t.get("finished") and t["finished"] > now - 86400)
    need = [-(-calls // lim["calls"])] if lim and lim.get("calls") else []
    if need and lim.get("seconds") and lat:
        need.append(-(-round(calls * lat) // max(1, round(lim["seconds"]))))
    return {"remaining": left,
            "estimate": {"basis": "worst case: all attempts + judge calls; seconds at mean measured latency",
                         "max_calls": calls, "max_seconds": round(calls * lat),
                         "ticks_needed_at_current_limits": max(need) if need else None},
            "measured_24h": {"solver_calls": used[0], "judge_calls": judged, "tokens": used[1], "model_seconds": round(used[2]),
                             "calls_charged_by_ticks": charged},
            "pending_replications": [{"proposal": r["id"], "experiment": json.loads(r["evidence"])["pending_replication"]}
                                     for r in c.execute("SELECT id, evidence FROM proposals WHERE status='proposed'")
                                     if json.loads(r["evidence"]).get("pending_replication")],
            "open_circuits": [dict(r) for r in c.execute("SELECT model, opened, reason FROM circuits")],
            "errors_24h": sorted(({"error": k, "jobs": v} for k, v in errors.items()), key=lambda e: -e["jobs"]),
            "recent_ticks": ticks[:10]}
