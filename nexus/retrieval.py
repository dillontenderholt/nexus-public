"""Label-free lesson selectors (they never read a lesson's `domain`) and the E5a offline benchmark.

Run the benchmark: python3 -m nexus.retrieval   (deterministic, no model calls, throwaway database)"""
from __future__ import annotations

import json
import re
import tempfile

STOP = set("the a an of in to and or is are be for with as by this that its it into return returns string strings "
           "function python int str bool list true false given each every on e g".split())


def _terms(text: str) -> set:
    return {w for w in re.findall(r"[a-z_]{3,}", text.lower()) if w not in STOP}


def _lesson_desc(text: str) -> str:
    m = re.search(r"Task `(.*?)`", text, re.S)
    return m.group(1) if m else text[:300]


def scored(c, owner: str, query: str, exclude=(), verified_only: bool = True) -> list:
    """All matching lessons with relevance (= -bm25, higher is better), deduplicated by text."""
    # each term quoted: an uppercase AND/OR/NOT/NEAR in a task text is a word, not an FTS5 operator
    terms = " OR ".join(f'"{t}"' for t in sorted(set(re.findall(r"[A-Za-z_]{3,}", query)))) or '""'
    ex = ",".join(str(int(i)) for i in exclude) or "-1"
    sql = ("SELECT m.*, -bm25(memories_fts) AS rel FROM memories_fts f JOIN memories m ON m.id=f.rowid "
           f"WHERE memories_fts MATCH ? AND m.owner IN (?, 'shared') AND m.id NOT IN ({ex})"
           + (" AND m.verified=1" if verified_only else "") + " AND m.status='active' ORDER BY rel DESC, m.id")
    out, seen = [], set()
    for r in c.execute(sql, (terms, owner)):
        if r["text"] not in seen:
            seen.add(r["text"]); out.append(dict(r))
    return out


JUDGE_PROMPT = ("You decide whether a past lesson is relevant to a new programming task.\n"
                "New task: {task}\nPast lesson was about: {lesson}\n"
                "Is the past lesson's specific knowledge (data formats, conventions, approach) applicable to the new task? "
                "Answer with exactly one word: yes or no.")


judge_calls = 0   # process-wide count of judge model calls (logged per run by experiment.solve)


def judge(model, query: str, lesson_text: str) -> bool:
    global judge_calls
    from .core import call_guard
    call_guard()
    judge_calls += 1
    try:
        text, _ = model.generate(JUDGE_PROMPT.format(task=query, lesson=_lesson_desc(lesson_text)))
    except Exception as e:
        e.model = model.alias   # the worker opens the judge's circuit, not the solver's
        raise
    m = re.search(r"\b(yes|no)\b", text.lower())
    return bool(m and m.group(1) == "yes")


def lesson_condition(m) -> dict:
    """Stored condition, else derived from the lesson's source task (older lessons predate conditions)."""
    from .applicability import condition_for
    from .tasks import registry
    ev = json.loads(m["evidence"]) if isinstance(m["evidence"], str) else m["evidence"]
    if ev.get("applicability"):
        return ev["applicability"]
    t = registry().get(ev.get("task"))
    return condition_for(t) if t else {}


def all_active(c, owner: str, exclude=()) -> list:
    ex = ",".join(str(int(i)) for i in exclude) or "-1"
    return [dict(r, rel=0.0) for r in c.execute(
        f"SELECT * FROM memories WHERE owner IN (?, 'shared') AND verified=1 AND status='active' AND id NOT IN ({ex}) ORDER BY id", (owner,))]


def select(c, owner: str, query: str, method: str, k: int = 3, exclude=(), model=None, task: dict = None) -> list:
    if method == "AC":   # E9: keep only lessons whose verifiable condition says APPLIES; abstain otherwise
        from .applicability import APPLIES, decide
        rel = {m["id"]: m["rel"] for m in scored(c, owner, query, exclude)}
        keep, seen = [], set()
        for m in all_active(c, owner, exclude):
            if m["text"] not in seen and decide(lesson_condition(m), task or {}) == APPLIES:
                seen.add(m["text"]); keep.append(dict(m, rel=rel.get(m["id"], 0.0)))
        return sorted(keep, key=lambda m: (-m["rel"], m["id"]))[:k]
    if method == "JV":   # E9: J, then S's format-conflict veto (core.format_conflict)
        from .core import format_conflict
        return [m for m in select(c, owner, query, "J", k, exclude) if not format_conflict(query, m["text"])]
    if method == "HY":   # E9 conservative hybrid: AC decides when it can; when INSUFFICIENT, JV and the judge must both agree
        from .applicability import APPLIES, INSUFFICIENT, decide
        jv = {m["id"] for m in select(c, owner, query, "JV", k, exclude)}
        keep, seen = [], set()
        for m in all_active(c, owner, exclude):
            if m["text"] in seen:
                continue
            d = decide(lesson_condition(m), task or {})
            if d == APPLIES or (d == INSUFFICIENT and m["id"] in jv and model is not None and judge(model, query, m["text"])):
                seen.add(m["text"]); keep.append(m)
        rel = {m["id"]: m["rel"] for m in scored(c, owner, query, exclude)}
        return sorted(keep, key=lambda m: (-rel.get(m["id"], 0.0), m["id"]))[:k]
    cands = scored(c, owner, query, exclude)
    if method == "L":   # LLM relevance judge over the global top-k candidates
        return [m for m in cands[:k] if judge(model, query, m["text"])]
    if method == "G":
        return cands[:k]
    if method == "S":   # core.select_lessons: weighted-word relevance + format-conflict veto (added after E5a ran: exploratory)
        from . import core
        from .experiment import BACKGROUND
        return core.select_lessons(c, owner, query, k=k, background=BACKGROUND, exclude=exclude)
    if method in ("R50", "R75"):
        if not cands:
            return []
        cut = cands[0]["rel"] * (0.5 if method == "R50" else 0.75)
        return [m for m in cands[:k] if m["rel"] >= cut]
    if method == "J":
        q = _terms(query)
        keep = []
        for m in cands:
            t = _terms(_lesson_desc(m["text"]))
            if q and t and len(q & t) / len(q | t) >= 0.25:
                keep.append(m)
        return keep[:k]
    raise ValueError(method)


def build_pool(c) -> dict:
    """One evaluator-verified synthetic lesson per task. Returns {task: memory id}."""
    from . import core
    from .sandbox import evaluate
    from .tasks import TASKS
    ids = {}
    for name, t in TASKS.items():
        assert evaluate(name, t["ref"], "pool")["passed"], name
        text = f"Task `{t['desc']}` passed the independent evaluator. Verified solution:\n{t['ref']}"
        ids[name] = core.remember(c, "shared", t["family"], text, {"synthetic": True, "task": name}, True)
    return ids


def benchmark(methods=("G", "R50", "R75", "J"), model=None) -> dict:
    from .db import connect
    from .tasks import TASKS
    c = connect(tempfile.mkdtemp() + "/e5a.db")
    ids = build_pool(c)
    fam_of = {ids[n]: TASKS[n]["family"] for n in ids}
    res = {}
    for meth in methods:
        P, R, inj = [], [], []
        for name, t in TASKS.items():
            fam = t["family"]
            relevant = {ids[n] for n in ids if TASKS[n]["family"] == fam and n != name}
            got = {m["id"] for m in select(c, "probe", t["desc"], meth, exclude=[ids[name]], model=model)}
            P.append(len(got & relevant) / len(got) if got else 1.0)          # empty retrieval: no false injection
            R.append(len(got & relevant) / len(relevant) if relevant else 1.0)
            held = select(c, "probe", t["desc"], meth, exclude=[i for i in ids.values() if fam_of[i] == fam], model=model)
            inj.append(1.0 if held else 0.0)
        p, r = sum(P) / len(P), sum(R) / len(R)
        res[meth] = {"precision": round(p, 3), "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
                     "false_injection_rate": round(sum(inj) / len(inj), 3), "queries": len(P)}
    eligible = {m: v for m, v in res.items() if v["false_injection_rate"] <= 0.2}
    res["chosen"] = max(eligible, key=lambda m: eligible[m]["f1"]) if eligible else None
    return res


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:          # python3 -m nexus.retrieval local-small  -> benchmark the LLM judge "L" with that model
        from .core import policy
        from .models import load
        print(json.dumps(benchmark(("L",), model=load(sys.argv[1], policy())), indent=1))
    else:
        print(json.dumps(benchmark(), indent=1))
