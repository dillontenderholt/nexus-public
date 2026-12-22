"""E9a: retrieval benchmark on the blind held-out families (pre-registered; see docs/RESULTS.md).
Run: python3 -m nexus.bench_e9 SC AC JV [L30 HY]   (L30/HY need a larger judge model: --judge local-large)"""
from __future__ import annotations

import json
import sys
import tempfile

TWIN = {"plain-coords": "survey-grid", "metric-volumes": "lab-volumes"}
ORIGINAL = ["parse_date", "days_between", "add_days", "is_weekend", "month_of", "parse_amount", "format_amount", "add_amounts",
            "max_amount", "quarter_of", "days_to_year_end", "weekday_name", "roman_to_int", "rle_encode", "is_balanced"]


def build(c):
    from . import core
    from .applicability import condition_for
    from .sandbox import evaluate
    from .tasks import registry
    from .tasks_e9 import TASKS_E9
    reg, fam_of, id_of = registry(), {}, {}
    for name in list(TASKS_E9) + ORIGINAL:
        t = reg[name]
        assert evaluate(name, t["ref"], "e9pool")["passed"], name
        mid = core.remember(c, "shared", t["family"], f"Task `{t['desc']}` passed the independent evaluator. Verified solution:\n{t['ref']}",
                            {"synthetic": True, "benchmark": "E9", "task": name, "applicability": condition_for(t)}, True)
        fam_of[mid], id_of[name] = t["family"], mid
    return fam_of, id_of


def select_for(c, method, task, exclude, judge):
    from .retrieval import select
    if method == "SC":
        from . import core
        return [m for m in core.recall(c, "probe", task["desc"], domain=task["family"]) if m["id"] not in set(exclude)]
    if method == "L30":
        return select(c, "probe", task["desc"], "L", exclude=exclude, model=judge, task=task)
    return select(c, "probe", task["desc"], method, exclude=exclude, model=judge, task=task)


def run(methods, judge=None) -> dict:
    from .db import connect
    from .tasks_e9 import TASKS_E9
    c = connect(tempfile.mkdtemp() + "/e9a.db")
    fam_of, id_of = build(c)
    out = {}
    for meth in methods:
        P, R, inj, twin = [], [], [], []
        for name, t in TASKS_E9.items():
            same = {i for i, f in fam_of.items() if f == t["family"]}
            relevant = same - {id_of[name]}
            got = {m["id"] for m in select_for(c, meth, t, [id_of[name]], judge)}
            P.append(len(got & relevant) / len(got) if got else 1.0)
            R.append(len(got & relevant) / len(relevant) if relevant else 1.0)
            held = select_for(c, meth, t, sorted(same), judge)
            inj.append(1.0 if held else 0.0)
            if t["family"] in TWIN:
                twin.append(1.0 if any(fam_of.get(m["id"]) == TWIN[t["family"]] for m in held) else 0.0)
        p, r = sum(P) / len(P), sum(R) / len(R)
        st = {"precision": round(p, 3), "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
              "false_injection": round(sum(inj) / len(inj), 3), "twin_false_injection": round(sum(twin) / len(twin), 3),
              "queries": len(P), "twin_queries": len(twin)}
        st["retrieval_accepted"] = st["false_injection"] <= 0.2 and st["twin_false_injection"] <= 0.2 and st["recall"] >= 0.3
        out[meth] = st
    return out


if __name__ == "__main__":
    args, judge = sys.argv[1:], None
    if "--judge" in args:
        i = args.index("--judge")
        from .core import policy
        from .models import load
        judge = load(args[i + 1], policy())
        args = args[:i] + args[i + 2:]
    print(json.dumps(run(args or ["SC", "AC"], judge), indent=1))
