"""E8 mechanism: keep knowledge honest as the world changes.

revalidate(lesson): re-run the lesson's verified code against the *current* evaluator on fresh cases.
  pass -> stays active; fail -> 'stale' (kept forever, excluded from recall).
check_conflicts(task): active lessons from the same source task whose code disagrees on fresh inputs.
  Lessons that fail revalidation go stale; if two or more still pass yet disagree, all of them are marked
  'conflict' (kept, not recalled) and an integrity event is audited for a human.
Deterministic; no model calls. Status changes only ever go active -> stale/conflict, plus an audited
operator reset back to active."""
from __future__ import annotations

import json
import re
import time

from .db import audit
from .sandbox import evaluate, run_calls
from .tasks import TASKS, fresh_cases


def lesson_code(text: str) -> str:
    return text.split("Verified solution:\n", 1)[1] if "Verified solution:\n" in text else ""


def source_task(m) -> str:
    ev = json.loads(m["evidence"])
    if ev.get("task") in TASKS:
        return ev["task"]
    t = re.search(r"Task `(\w+)\(", m["text"])
    return t.group(1) if t and t.group(1) in TASKS else None


def revalidate(c, mem_id: int, actor: str = "revalidator") -> dict:
    m = c.execute("SELECT * FROM memories WHERE id=?", (mem_id,)).fetchone()
    task, code = source_task(m), lesson_code(m["text"])
    if not task or not code:
        return {"id": mem_id, "checked": False, "reason": "no source task or code"}
    ev = evaluate(task, code, seed=f"reval:{mem_id}:{int(time.time())}")
    if not ev["passed"] and m["status"] == "active":
        c.execute("UPDATE memories SET status='stale' WHERE id=?", (mem_id,))
        audit(c, actor, "memory.stale", id=mem_id, task=task, hidden=f"{ev['hidden_passed']}/{ev['hidden_total']}")
    return {"id": mem_id, "checked": True, "passed": ev["passed"], "task": task}


def check_conflicts(c, task: str, actor: str = "revalidator") -> dict:
    rows = [m for m in c.execute("SELECT * FROM memories WHERE status='active' AND verified=1") if source_task(m) == task]
    alive = [m for m in rows if revalidate(c, m["id"], actor).get("passed")]
    if len(alive) < 2:
        return {"task": task, "active": [m["id"] for m in alive], "conflict": []}
    calls = [list(a) for a in fresh_cases(task, f"conflict:{task}:{int(time.time())}")]
    outs = {m["id"]: json.dumps(run_calls(lesson_code(m["text"]), task, calls)) for m in alive}
    distinct = {}
    for mid, o in outs.items():          # identical behaviour (e.g. an owner copy and its shared copy) is not a conflict
        distinct.setdefault(o, []).append(mid)
    if len(distinct) < 2:
        return {"task": task, "active": [m["id"] for m in alive], "conflict": []}
    ids = [m["id"] for m in alive]
    c.execute(f"UPDATE memories SET status='conflict' WHERE id IN ({','.join('?' * len(ids))})", ids)
    audit(c, actor, "integrity.conflict", task=task, lessons=ids, note="lessons pass the evaluator yet disagree; human review")
    return {"task": task, "active": [], "conflict": ids}


def sweep(c, actor: str = "revalidator") -> dict:
    """Revalidate every active verified lesson, then check same-task conflicts. Safe to run from `tick`."""
    out = {"stale": 0, "conflict": 0, "checked": 0}
    for m in c.execute("SELECT id FROM memories WHERE status='active' AND verified=1").fetchall():
        r = revalidate(c, m["id"], actor)
        out["checked"] += r.get("checked", False)
        out["stale"] += r.get("checked", False) and not r.get("passed")
    for task in TASKS:
        out["conflict"] += len(check_conflicts(c, task, actor)["conflict"])
    return out


def reset(c, mem_id: int, actor: str, note: str) -> None:
    """Operator-only: return a stale/conflict lesson to active (e.g. after resolving a conflict)."""
    c.execute("UPDATE memories SET status='active' WHERE id=?", (mem_id,))
    audit(c, actor, "memory.reset", id=mem_id, note=note)
