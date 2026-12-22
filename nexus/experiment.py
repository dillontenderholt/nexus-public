"""Controlled learning experiments.

Design: a learner identity solves each learnable family's learn task with evaluator feedback; the
verified lesson is promoted to shared memory. A solver identity (possibly on a different model, in a
later process) then attempts unfamiliar tasks under two conditions with *paired* fresh hidden cases:
  baseline  no recall
  memory    global recall (k=3) from its own + shared verified memory, query = task description only
Each transfer attempt may retry once with feedback (failure recovery). Metrics per family:
first-try pass, pass after retry, retrieval precision, and 'misled' (memory failed where the paired
baseline passed: evidence that accumulated experience introduced a wrong assumption)."""
from __future__ import annotations

import json
from pathlib import Path
import time
from math import comb

from . import core
from .db import audit
from .models import ModelBlocked, ModelUnavailable, choose, load, timed
from .sandbox import evaluate, extract_code
from .tasks import TASKS, prompt, registry


# Unlabeled task descriptions as the selector's word-rarity background (families are never read from it).
BACKGROUND = [t["desc"] for t in TASKS.values()]


def load_renders(path, sha):
    """Frozen E12 renderings {memory_id: {"R1": text, ...}}; the sha256 pinned at plan time must still match."""
    import hashlib
    if not path:
        raise ValueError("rep: conditions need --renders")
    raw = Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha:
        raise ValueError(f"renders file {path} changed since the experiment was planned")
    return json.loads(raw)


def recall_for(c, ident: str, task: dict, condition: str, pol: dict) -> list:
    """Experimental conditions are explicit; 'policy' is the normal production path (policy.json recall)."""
    if condition == "memory":
        return core.recall(c, ident, task["desc"])                          # global (E1-E3 protocol)
    if condition == "memory_scoped":
        return core.recall(c, ident, task["desc"], domain=task["family"])   # E4 candidate
    if condition.startswith("sel:"):   # experimental selector, e.g. sel:AC, sel:L (judge model from payload)
        from .retrieval import select
        from .models import load as _load
        meth, judge = condition[4:], task.get("_judge")
        return select(c, ident, task["desc"], meth, model=_load(judge, pol) if judge else None, task=task)
    if condition == "memory_selected":
        return core.select_lessons(c, ident, task["desc"], background=BACKGROUND)   # E5 candidate: no family label used
    if condition.startswith("set:"):   # ablation arm: exactly these verified, active lessons ('set:' = none)
        ids = [int(i) for i in condition[4:].split(",") if i]
        rows = [dict(r) for r in c.execute(f"SELECT * FROM memories WHERE verified=1 AND status='active' AND id IN ({','.join('?' * len(ids))})", ids)]
        if len(rows) != len(ids):
            raise ValueError(f"ablation set {ids}: lessons missing, unverified or not active")
        return sorted(rows, key=lambda r: ids.index(r["id"]))
    if condition.startswith("rep:"):   # E12 representation arm: scoped recall, lesson text swapped for a frozen pre-rendered form
        mems = core.recall(c, ident, task["desc"], domain=task["family"])
        if condition == "rep:R0":
            return mems
        renders = load_renders(task.get("_renders"), task.get("_renders_sha"))
        return [dict(m, text=renders[str(m["id"])][condition[4:]]) for m in mems]   # KeyError = unrendered lesson: fail, never fall back
    if condition == "policy":
        r = pol.get("recall", {"mode": "off"})
        if r["mode"] == "scoped" and task["family"] in r.get("domains", []):
            return core.recall(c, ident, task["desc"], k=r.get("k", 3), domain=task["family"])
        if r["mode"] == "global":
            return core.recall(c, ident, task["desc"], k=r.get("k", 3))
    return []   # baseline, baseline_rep (E11+ A/A arm: same prompt as baseline, separate label)


def resolve_model(c, ident: dict, family: str, pol: dict) -> str:
    """'auto' identities pick from evidence among allowed models whose circuit is closed."""
    if ident["model"] != "auto":
        return ident["model"]
    healthy = [m for m in pol.get("auto_candidates", []) if m in pol["allowed_models"] and m not in core.open_circuits(c)]
    return choose(c, healthy, family)


def solve(c, p: dict, pol: dict, hb=None) -> tuple:
    """Run a job's attempts WITHOUT writing: returns (evaluation, write). `write(c)` records runs, credibility,
    the lesson and the audit entry; the worker calls it inside core.commit_job, so a job's results land once,
    atomically, and only while the worker still owns the lease. hb: Heartbeat; if it lost the lease, stop early.
    On any exception the attempts made so far are attached as `e.partial` so the rollback can be audited."""
    ident, task = core.identity(c, p["identity"]), registry()[p["task"]]
    alias = resolve_model(c, ident, task["family"], pol)
    model = load(alias, pol)
    from . import retrieval
    j0 = retrieval.judge_calls
    mems = recall_for(c, ident["id"], dict(task, _judge=p.get("judge"), _renders=p.get("renders"), _renders_sha=p.get("renders_sha")),
                      p["condition"], pol)
    judged = {"judge_calls": retrieval.judge_calls - j0} if p.get("judge") else {}
    trace = ([[r["id"], r["score"], r["reason"]] for r in core.rank_lessons(c, ident["id"], task["desc"], BACKGROUND)][:10]
             if p["condition"] == "memory_selected" else None)
    fb, ev, code, runs, credits = None, {"passed": False}, "", [], []
    try:
        for attempt in range(1, p.get("attempts", 1) + 1):
            if core.stopped():
                raise core.Stopped(f"STOP present before attempt {attempt}")
            if hb is not None and hb.lost:
                raise core.LeaseLost(f"lease lost before attempt {attempt}")
            text, tokens, lat = timed(model, prompt(p["task"], mems, fb, p.get("protocol", "v1")), bool(mems))
            code = extract_code(text)
            ev = evaluate(p["task"], code, seed=f"{p['experiment']}:{p['task']}:{p.get('trial', 0)}:{attempt}",
                          rich=p.get("feedback") == "rich")
            runs.append((p["experiment"], ident["id"], f"{task['family']}/{p['task']}", p["condition"],
                         attempt, int(ev["passed"]), alias, tokens, lat,
                         json.dumps({**ev, "trial": p.get("trial", 0), "memories": [m["id"] for m in mems],
                                     "memory_domains": [m["domain"] for m in mems], **judged,
                                     "code": code[:8000],   # E11+: application diagnosis needs what the solver wrote
                                     **({"recall_trace": trace} if trace is not None else {})}), time.time()))
            credits.append(ev["passed"])
            if ev["passed"]:
                break
            fb = ev["feedback"]
    except BaseException as e:
        e.partial = [{"attempt": r[4], "passed": bool(r[5])} for r in runs]
        raise
    lesson = None
    if ev["passed"] and p.get("learn"):
        lesson = (f"Task `{task['desc']}` passed the independent evaluator after feedback: {fb}.\nVerified solution:\n{code}"
                  if fb else f"Task `{task['desc']}` passed the independent evaluator. Verified solution:\n{code}")
    from .applicability import condition_for

    def write(wc, job_id=None):
        for r in runs:
            wc.execute("INSERT INTO runs(experiment,identity,task,condition,attempt,passed,model,tokens,latency,detail,created,job_id) "
                       "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", r + (job_id,))
        for passed in credits:
            core.credit(wc, ident["id"], task["family"], passed)
        if lesson:
            mid = core.remember(wc, ident["id"], task["family"], lesson,
                                {"experiment": p["experiment"], "task": p["task"], "evaluator": "fresh-hidden-cases",
                                 "applicability": condition_for(task)}, True)
            core.promote(wc, mid, by="evaluator")
        audit(wc, ident["id"], "task.result", experiment=p["experiment"], task=p["task"], condition=p["condition"], passed=ev["passed"])
    write.attempts = [{"attempt": r[4], "passed": bool(r[5])} for r in runs]
    return ev, write


def fisher_one_sided(a_pass, a_n, b_pass, b_n) -> float:
    """P(group A >= observed passes | no difference), hypergeometric."""
    k, n = a_pass + b_pass, a_n + b_n
    return sum(comb(k, x) * comb(n - k, a_n - x) for x in range(a_pass, min(k, a_n) + 1)) / comb(n, a_n)


def plan(c, exp_id: str, trials: int, protocol: str = "v2", families=None, learner="alpha", solver="beta",
         learn: bool = True, include_learn_tasks: bool = False, attempts: int = 2,
         conditions=("baseline", "memory"), feedback: str = "single", judge: str = None, renders: str = None) -> int:
    if not judge and {"sel:L", "sel:HY"} & set(conditions):
        raise ValueError("sel:L / sel:HY need a judge model (--judge)")
    rep = {}
    if any(x.startswith("rep:R") and x != "rep:R0" for x in conditions):
        import hashlib
        if not renders:
            raise ValueError("rep:R1..R4 need a frozen renders file (--renders)")
        rep = {"renders": str(Path(renders).resolve()), "renders_sha": hashlib.sha256(Path(renders).read_bytes()).hexdigest()}
    fams = families or sorted({t["family"] for t in TASKS.values()})
    n = 0
    if learn:
        for name, t in registry().items():
            if t["family"] in fams and t.get("learn"):
                core.enqueue(c, "solve", dict(experiment=exp_id, identity=learner, task=name, condition="learn",
                                              attempts=3, learn=True, protocol=protocol, feedback=feedback)); n += 1
    for trial in range(trials):
        for name, t in registry().items():
            if t["family"] not in fams or (t.get("learn") and not include_learn_tasks):
                continue
            for cond in conditions:
                extra = {"judge": judge} if judge and cond.startswith("sel:") else {}   # judge model for sel:L / sel:HY
                extra.update(rep if cond.startswith("rep:") else {})
                core.enqueue(c, "solve", dict(experiment=exp_id, identity=solver, task=name, condition=cond,
                                              trial=trial, attempts=attempts, protocol=protocol, **extra)); n += 1
    audit(c, "operator", "experiment.plan", id=exp_id, trials=trials, protocol=protocol, families=fams,
          learner=learner, solver=solver, learn=learn, conditions=list(conditions), judge=judge, jobs=n)
    return n


def work(c, pol: dict, experiment: str = None, log=print, budget: core.Budget = None) -> int:
    """Drain the queue (optionally one experiment's jobs) within policy limits. budget: shared across calls (tick);
    by default a fresh one of policy max_model_calls_per_run. Returns the calls charged by this call.
    Guard refusals fail a job at once; provider failures retry, and `circuit_threshold` consecutive
    failures of one model park all its queued jobs as 'blocked' (records kept; `nexus unblock MODEL`).
    Every outcome goes through core.commit_job: recorded once, and only while this worker owns the lease."""
    # default: judge calls logged (runs.detail.judge_calls) but not charged, as before; tick passes a budget that charges them
    budget = budget or core.Budget(pol["max_model_calls_per_run"], count_judge=False)
    calls, streak = 0, {}
    core.no_calls_after = budget.no_calls_after   # shortcut: module global, fine while a process runs one worker
    def rolled_back(job, partial, reason):
        """Discarded partial attempts are recorded, so analyses can count or exclude affected jobs."""
        if partial:
            audit(c, job["worker"], "job.rolled_back", job=job["id"], claim_attempt=job["attempts"], reason=reason,
                  attempts_reached=len(partial), discarded=partial)

    while not core.stopped() and budget.allows(1) and (job := core.claim(c, experiment=experiment)):
        p = json.loads(job["payload"])
        cost = core.job_cost(p, budget.count_judge)
        if not budget.allows(cost):
            c.execute("UPDATE jobs SET state='queued', attempts=attempts-1, lease_until=NULL, lease_token=NULL WHERE id=? AND lease_token=?",
                      (job["id"], job["lease_token"]))
            break
        budget.charge(cost)
        alias = core.identity(c, p["identity"])["model"]
        try:
            with core.Heartbeat(c, job) as hb:
                ev, write = solve(c, p, pol, hb)
            if core.commit_job(c, job, True, ev, lambda wc: write(wc, job["id"])):
                streak[alias] = 0
                if p.get("judge"):
                    streak[p["judge"]] = 0   # only consecutive judge failures open its circuit
                log(f"job {job['id']:>3} {p['identity']:<6} {p['condition']:<13} {p['task']:<16} {'PASS' if ev['passed'] else 'fail'}")
            else:
                rolled_back(job, write.attempts, "lease lost at commit")
                log(f"job {job['id']} lease lost before commit: results discarded (another worker owns it)")
        except core.Stopped as e:   # requeue without spending an attempt, then stop this worker
            c.execute("UPDATE jobs SET state='queued', attempts=attempts-1, lease_until=NULL, lease_token=NULL WHERE id=? AND lease_token=?",
                      (job["id"], job["lease_token"]))
            rolled_back(job, getattr(e, "partial", None), "stop")
            if core.cut_off_by_quiet_hours() and not budget.reason:   # a hung call ended at the cutoff, just before it
                budget.reason = "quiet hours"
            log(f"job {job['id']} requeued: {e}"); break
        except core.LeaseLost as e:
            core.commit_job(c, job, False, {"error": str(e)})          # refused (and audited) unless we still own it
            rolled_back(job, getattr(e, "partial", None), "lease lost")
            log(f"job {job['id']} {e}; stopped early")
        except ModelBlocked as e:
            if core.commit_job(c, job, False, {"blocked": str(e)}, final=True):
                audit(c, "guard", "model.blocked", job=job["id"], reason=str(e)[:300])
            rolled_back(job, getattr(e, "partial", None), "guard refused")
            log(f"job {job['id']} blocked by guard: {e}")
        except ModelUnavailable as e:
            mine = core.commit_job(c, job, False, {"error": str(e)})
            rolled_back(job, getattr(e, "partial", None), "provider unavailable")
            bad = getattr(e, "model", alias)   # a judge outage is the judge model's, not the solver's
            streak[bad] = streak.get(bad, 0) + 1
            log(f"job {job['id']} provider error ({streak[bad]} in a row): {str(e)[:120]}")
            if streak[bad] >= pol.get("circuit_threshold", 3):
                if mine:   # park the tripping job too, even if this failure used its last attempt (unblock resets attempts)
                    c.execute("UPDATE jobs SET state='blocked' WHERE id=? AND state IN ('queued','failed')", (job["id"],))
                n = core.block_model(c, bad, str(e)) + 1
                log(f"circuit open for {bad}: {n} jobs parked as blocked")
        except Exception as e:  # noqa: BLE001 - recorded, job retried up to max_attempts
            core.commit_job(c, job, False, {"error": repr(e)[:300]})
            rolled_back(job, getattr(e, "partial", None), "error")
            log(f"job {job['id']} error: {e!r}")
        calls += cost
    core.no_calls_after = None
    if budget.no_calls_after is not None and time.time() >= budget.no_calls_after and not budget.reason:
        budget.reason = "quiet hours"   # a job was stopped mid-way by call_guard
    if budget.reason and not budget.audited:   # once per budget, not per work() call
        budget.audited = True
        audit(c, "policy", {"calls": "limit.max_model_calls", "time": "limit.time"}.get(budget.reason, "limit.quiet_hours"),
              calls=budget.used, limit=budget.calls, jobs=budget.jobs)
        log(f"{budget.reason} budget reached; remaining jobs stay queued")
    return calls


def report(c, exp_id: str) -> dict:
    rows = [dict(r, **json.loads(r["detail"])) for r in c.execute("SELECT * FROM runs WHERE experiment=? ORDER BY id", (exp_id,))]
    out = {"experiment": exp_id, "learn": {}, "families": {}}
    by = {}
    for r in rows:
        if r["condition"] == "learn":
            if r["passed"]:
                out["learn"][r["task"]] = f"passed on attempt {r['attempt']}"
            continue
        by.setdefault((r["task"], r["condition"], r.get("trial", 0)), []).append(r)
    fams = {}
    for (task, cond, trial), att in by.items():
        fams.setdefault(task.split("/")[0], {})
        fams[task.split("/")[0]].setdefault(cond, []).append(
            {"task": task, "trial": trial, "first": att[0]["passed"], "final": max(a["passed"] for a in att),
             "domains": att[0].get("memory_domains", [])})
    for fam, d in sorted(fams.items()):
        b = d.get("baseline", [])
        out["families"][fam] = {}
        for cond in sorted(k for k in d if k != "baseline"):
            st = _compare(b, d[cond], fam)
            if cond == "memory":   # E1-E3 report shape
                out["families"][fam].update({k.replace("treat", "memory"): v for k, v in st.items()})
            else:
                out["families"][fam][cond] = st
    return out


def selector_eval(c, owner: str, items) -> dict:
    """Offline, no model calls: for (description, family) pairs, which lesson domains would each recall
    strategy show? The family label is used only to score, never to select. A shown lesson is relevant
    iff its domain equals the task's family; a task 'needs' recall iff a lesson of its family exists."""
    have = {r[0] for r in c.execute("SELECT DISTINCT domain FROM memories WHERE verified=1 AND owner IN (?, 'shared')", (owner,))}
    strategies = {"global": lambda d: core.recall(c, owner, d), "selected": lambda d: core.select_lessons(c, owner, d, background=BACKGROUND)}
    out = {}
    for name, fn in strategies.items():
        tp = fp = fn_ = 0
        cases = []
        for desc, fam in items:
            doms = [m["domain"] for m in fn(desc)]
            good, bad = sum(d == fam for d in doms), sum(d != fam for d in doms)
            miss = int(fam in have and not good)
            tp, fp, fn_ = tp + good, fp + bad, fn_ + miss
            cases.append({"task": desc.split("(")[0], "family": fam, "shown": doms, "ok": not bad and not miss})
        out[name] = {"precision": f"{tp}/{tp + fp}", "tasks_missing_their_lesson": fn_,
                     "tasks_shown_a_foreign_lesson": sum(1 for x in cases if any(d != x["family"] for d in x["shown"])),
                     "all_correct": f"{sum(x['ok'] for x in cases)}/{len(cases)}", "cases": cases}
    return out


def _compare(b: list, m: list, fam: str) -> dict:
    bf, mf = sum(x["first"] for x in b), sum(x["first"] for x in m)
    recalled = [dom for x in m for dom in x["domains"]]
    pair = {(x["task"], x["trial"]): x["first"] for x in b}
    return {
        "baseline_first": f"{bf}/{len(b)}", "treat_first": f"{mf}/{len(m)}",
        "baseline_after_retry": f"{sum(x['final'] for x in b)}/{len(b)}",
        "treat_after_retry": f"{sum(x['final'] for x in m)}/{len(m)}",
        "p_treat_better": float(f"{fisher_one_sided(mf, len(m), bf, len(b)):.3g}") if b and m else None,
        "p_treat_worse": float(f"{fisher_one_sided(bf, len(b), mf, len(m)):.3g}") if b and m else None,
        "pairs_helped": sum(1 for x in m if x["first"] and pair.get((x["task"], x["trial"])) == 0),
        "pairs_misled": sum(1 for x in m if not x["first"] and pair.get((x["task"], x["trial"])) == 1),
        # E11+: only pairs whose treatment prompt actually held a lesson; the rest are identical prompts (noise, not lesson harm)
        "attributable_helped": sum(1 for x in m if x["domains"] and x["first"] and pair.get((x["task"], x["trial"])) == 0),
        "attributable_misled": sum(1 for x in m if x["domains"] and not x["first"] and pair.get((x["task"], x["trial"])) == 1),
        "retrieval_precision": f"{sum(dom == fam for dom in recalled)}/{len(recalled)}" if recalled else "no recall",
    }
