"""Verifiable lesson applicability conditions (E9 candidate "AC").

A lesson's condition is the set of input *shapes* its source task was verified on: every string input is
reduced to a skeleton (digit runs -> '9', letter runs -> 'a', other characters kept, a leading '-' sign
ignored). A new task's evidence is the skeletons of its *public* inputs (its `sample` and `feedback` case),
never its hidden test cases. Decision, three-valued:
  APPLIES       task and lesson share a skeleton
  NOT_APPLICABLE task shows string inputs, none with a lesson skeleton
  INSUFFICIENT  task or lesson has no string inputs (nothing checkable): a conservative selector abstains
Deterministic, no model calls. Known limit: two different conventions with the same skeleton look alike."""
from __future__ import annotations

import re

APPLIES, NOT_APPLICABLE, INSUFFICIENT = "applies", "not_applicable", "insufficient"


def skeleton(s: str) -> str:
    s = s[1:] if s.startswith("-") else s
    return re.sub(r"[A-Za-z]+", "a", re.sub(r"\d+", "9", s))


def shapes(args) -> set:
    out = set()
    for a in args or ():
        if isinstance(a, str):
            out.add(skeleton(a))
        elif isinstance(a, (list, tuple)):
            out |= shapes(a)
    return out


def public_inputs(task: dict) -> list:
    """The evidence a task makes public before solving: its sample and its designated feedback case."""
    return [x for x in (task.get("sample"), task.get("feedback")) if x]


def task_shapes(task: dict) -> set:
    return set().union(*(shapes(x) for x in public_inputs(task))) if task else set()


def condition_for(task: dict) -> dict:
    """Condition stored with a lesson learned on `task` (public inputs + fixed examples)."""
    ex = public_inputs(task) + list(task.get("examples", []))
    return {"kind": "input-shape", "shapes": sorted(set().union(*(shapes(x) for x in ex))) if ex else []}


def decide(cond: dict, task: dict) -> str:
    lesson, here = set((cond or {}).get("shapes", [])), task_shapes(task)
    if not lesson or not here:
        return INSUFFICIENT
    return APPLIES if lesson & here else NOT_APPLICABLE
