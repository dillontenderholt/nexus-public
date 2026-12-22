"""Lesson attribution: did showing lesson L *cause* a better first try?

A pass after recall is not evidence that the lesson helped: the task may be easy, the model may get lucky,
and L usually arrives with other lessons. We therefore only estimate from *clean paired contrasts*:

  pair   two first attempts with the same (experiment, task, trial, model). Same seed means the same hidden
         cases and the same task difficulty, so the arms differ only in their prompt.
  clean  their lesson sets differ by exactly L:  with = context ∪ {L},  without = context.
  alone  context is empty (L vs nothing); with_others: context is non-empty (L's marginal value next to
         other lessons). They are reported separately: two lessons that teach the same thing each help
         alone and add nothing together (an interaction, not a contradiction).

Per (lesson, model, context kind): b = pairs where only the with-L arm passed, c = only the without-L arm.
Effect = (b - c) / pairs. p = exact two-sided sign test on the discordant pairs (concordant pairs carry no
information about L). The noise floor is real (E4: ~1 discordant pair in 9 with *identical* prompts),
which is why a single pair proves nothing. Holm adjusts p across every estimate in a report. Effects are also kept per task, and `heterogeneous` flags a
lesson that helps some tasks and hurts others (the pooled effect can then be ~0 while both are real).
Comparisons whose sets differ by more than L are counted as `confounded` and never used.
Observational runs (global/scoped recall vs baseline) usually give no clean contrast for a lesson that is
always shown with another one: such a lesson is reported as unidentified, not as effective.
`plan_ablation` creates the controlled arms that identify each lesson.

Nothing here changes recall: an effectiveness-driven retrieval policy is NOT implemented and needs
independent validation and an operator decision first."""
from __future__ import annotations

import json
from math import comb

from . import core
from .db import audit
from .tasks import TASKS


def first_attempts(c, experiments=None) -> list:
    q, args = "SELECT * FROM runs WHERE attempt=1 AND condition != 'learn'", []
    if experiments:
        q += f" AND experiment IN ({','.join('?' * len(experiments))})"
        args = list(experiments)
    out = []
    for r in c.execute(q + " ORDER BY id", args):
        d = json.loads(r["detail"] or "{}")
        # same seed and same solver identity: arms differ only in their lesson set (protocol is fixed per experiment by plan())
        out.append({"key": (r["experiment"], r["task"], d.get("trial", 0), r["model"], r["identity"]), "mems": frozenset(d.get("memories", [])),
                    "passed": bool(r["passed"]), "condition": r["condition"], "model": r["model"], "task": r["task"]})
    return out


def sign_test(b: int, c: int) -> float:
    """Exact two-sided binomial test of b vs c discordant pairs (p=0.5)."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(comb(n, i) for i in range(0, min(b, c) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def contrasts(rows: list, lesson: int) -> dict:
    """Clean contrasts for `lesson`, plus a count of confounded ones (sets differ by more than the lesson)."""
    groups = {}
    for r in rows:                                   # one run per (key, lesson set): repeats would double-count a pair
        groups.setdefault(r["key"], {}).setdefault(r["mems"], r)
    clean, confounded = [], 0
    for key, arms in groups.items():
        for mems, w in arms.items():
            if lesson not in mems:
                continue
            wo = arms.get(mems - {lesson})
            if wo is not None:
                clean.append({"key": key, "with": w["passed"], "without": wo["passed"], "context": sorted(mems - {lesson})})
            else:
                confounded += 1                      # a with-L arm with no exact without-L partner
    return {"clean": clean, "confounded": confounded}


def estimate(rows: list, lesson: int) -> list:
    """One row per (model, context kind) with paired counts, effect and raw p."""
    con, out, cells = contrasts(rows, lesson), [], {}
    for x in con["clean"]:
        cells.setdefault((x["key"][3], "with_others" if x["context"] else "alone"), []).append(x)
    for (model, kind), xs in sorted(cells.items()):
        b = sum(1 for x in xs if x["with"] and not x["without"])
        cc = sum(1 for x in xs if x["without"] and not x["with"])
        by_task = {}
        for x in xs:
            t = by_task.setdefault(x["key"][1], [0, 0, 0])                  # helped, hurt, pairs
            t[0] += x["with"] and not x["without"]; t[1] += x["without"] and not x["with"]; t[2] += 1
        nets = [h - u for h, u, _ in by_task.values()]
        out.append({"lesson": lesson, "model": model, "context": kind, "pairs": len(xs), "helped": b, "hurt": cc,
                    "effect": round((b - cc) / len(xs), 3), "p": sign_test(b, cc), "by_task": by_task,
                    # pooled effects can cancel: a lesson may fix one task family and mislead another
                    "heterogeneous": any(n > 0 for n in nets) and any(n < 0 for n in nets)})
    return out


def naive(rows: list, lesson: int) -> dict:
    """First-try pass rate when the lesson was shown. NOT causal: kept only to show how it misleads."""
    shown = [r for r in rows if lesson in r["mems"]]
    return {"shown": len(shown), "pass_rate_when_shown": round(sum(r["passed"] for r in shown) / len(shown), 3) if shown else None}


def holm(ps: list) -> list:
    order, adj, run = sorted(range(len(ps)), key=lambda i: ps[i]), [1.0] * len(ps), 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (len(ps) - rank) * ps[i]))
        adj[i] = run
    return adj


def report(c, experiments=None, lessons=None) -> dict:
    rows = first_attempts(c, experiments)
    ids = sorted(lessons or {m for r in rows for m in r["mems"]})
    est = [e for L in ids for e in estimate(rows, L)]
    for e, a in zip(est, holm([e["p"] for e in est])):
        e["p_holm"] = round(a, 4)
        e["verdict"] = ("helps" if e["effect"] > 0 else "hurts") if a < 0.05 else "no detectable effect"
    out = {}
    for L in ids:
        con = contrasts(rows, L)
        mine = [e for e in est if e["lesson"] == L]
        out[L] = {"estimates": mine, "confounded_comparisons": con["confounded"], "naive": naive(rows, L),
                  "identified": bool(mine)}
    return out


def plan_ablation(c, exp_id: str, lessons: list, tasks=None, trials: int = 3, solver: str = "beta",
                  protocol: str = "v2", attempts: int = 1) -> int:
    """Controlled arms on identical hidden cases: none, each lesson alone, all, all minus each.
    Condition 'set:1,4' shows exactly lessons 1 and 4. attempts=1: attribution uses first tries only."""
    lessons = sorted(set(lessons))
    arms = {(), tuple(lessons)} | {(L,) for L in lessons} | {tuple(x for x in lessons if x != L) for L in lessons}
    names = tasks or [n for n, t in TASKS.items() if not t.get("learn")]
    n = 0
    for trial in range(trials):
        for name in names:
            for arm in sorted(arms):
                core.enqueue(c, "solve", dict(experiment=exp_id, identity=solver, task=name, condition="set:" + ",".join(map(str, arm)),
                                              trial=trial, attempts=attempts, protocol=protocol)); n += 1
    audit(c, "operator", "experiment.plan_ablation", id=exp_id, lessons=lessons, tasks=names, trials=trials, arms=len(arms), jobs=n)
    return n
