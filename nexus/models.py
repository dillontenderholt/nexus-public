"""Provider-independent model access.

Every real call goes through the guards of ai-infra, a separate local model router that is not part of this repository:
  router.check    project permission, privacy tier, approval, monthly budget, provider set up
  security.redact secret-like strings removed before sending
  ledger.record   tokens/cost/latency/status in ai-infra's ledger (project 'nexus')
plus NEXUS policy.json allowed_models. Not used from ai-infra: its response cache (experiments
need independent samples) and drafts.
`mock` / `mock-down` are deterministic stand-ins for tests."""
from __future__ import annotations

import os
import re
import sys
import time
import uuid
from pathlib import Path

AIINFRA = Path(os.path.expanduser(os.environ.get("AIINFRA_HOME") or "/nonexistent/ai-infra"))   # no default: set it to use real models
AIINFRA_PROJECT = "nexus"


class ModelBlocked(Exception):
    """A guard refused the call. Not retryable: retrying cannot change a policy decision."""


class ModelUnavailable(Exception):
    """Provider failed (down, crashed, timed out). Retryable; repeated failures open the circuit."""


class Model:
    def __init__(self, alias: str):
        self.alias = alias

    def generate(self, prompt: str, sends_memory: bool = False) -> tuple:  # -> (text, tokens)
        raise NotImplementedError


class MockModel(Model):
    """Deterministic stand-in with the failure modes we measure: it knows a hidden convention only
    when a concrete example of it is in the prompt, and it is *misled* on iso-dates when a DD.MM
    lesson is in the prompt (so the pipeline's negative-transfer detection can be tested)."""
    DM, MONEY = r"\d\d\.\d\d\.\d{4}", r"\d\.\d{3},\d\d"

    def generate(self, prompt: str, sends_memory: bool = False) -> tuple:
        from .tasks import TASKS
        if self.alias == "mock-down":
            raise ModelUnavailable("mock provider is down")
        time.sleep(float(os.environ.get("NEXUS_MOCK_DELAY", 0)))
        j = re.search(r"New task: (.*?)\nPast lesson was about: (.*?)\nIs the past lesson", prompt, re.S)   # both may span lines
        if j:   # relevance-judge prompt (retrieval.judge): yes iff task and lesson share >=2 words of 4+ letters
            words = lambda s: set(re.findall(r"[a-z]{4,}", s.lower()))
            return ("yes" if len(words(j.group(1)) & words(j.group(2))) >= 2 else "no"), len(prompt) // 4
        name = re.search(r"Write a Python function `(\w+)", prompt).group(1)
        fam, ref = TASKS[name]["family"], TASKS[name]["ref"]
        good = {"ledger-dates": re.search(self.DM, prompt), "ledger-money": re.search(self.MONEY, prompt),
                "iso-dates": not re.search(self.DM, prompt), "algorithms": True}[fam]
        code = ref if good else f"def {name}(*a):\n    raise NotImplementedError"
        return f"```python\n{code}\n```", len(prompt) // 4


class AiInfraModel(Model):
    def __init__(self, alias: str):
        super().__init__(alias)
        if not (AIINFRA / "aiinfra").is_dir():
            raise ModelBlocked(f"{alias}: real models need the separate ai-infra router (set AIINFRA_HOME); only `mock` works without it")
        if str(AIINFRA) not in sys.path:
            sys.path.insert(0, str(AIINFRA))
        from aiinfra import config, ledger, projects, providers, router, security  # noqa: E402
        from aiinfra.protocol import TaskSpec  # noqa: E402
        self.ledger, self.router, self.security, self.TaskSpec = ledger, router, security, TaskSpec
        self.project = projects.load(AIINFRA_PROJECT)
        reg = config.models()
        if alias not in reg["models"]:
            raise ModelBlocked(f"{alias}: unknown to ai-infra")
        self.m = reg["models"][alias]
        self.pcfg = reg["providers"][self.m["provider"]]
        self.p = providers.get(self.m["provider"], self.pcfg)

    def generate(self, prompt: str, sends_memory: bool = False) -> tuple:
        # include_context marks prompts carrying recalled memory as project data for the privacy rule
        spec = self.TaskSpec(objective=prompt[:300], project=AIINFRA_PROJECT, task_type="code_review", model=self.alias,
                             include_context=sends_memory, workflow="nexus", task_id="nexus-" + uuid.uuid4().hex[:10])
        prompt, n_red = self.security.redact(prompt)
        why = self._check(spec, len(prompt) // 4)
        if why and why.startswith("not set up"):
            # Availability is transient (ai-infra's probe has a 2 s timeout and caches its answer per process):
            # never a permanent refusal. Re-probe once; if still down, let the circuit breaker decide.
            time.sleep(5)
            why = self._check(spec, len(prompt) // 4)
            if why and why.startswith("not set up"):
                self._log(spec, "error", {}, 0, why)
                raise ModelUnavailable(f"{self.alias}: {why}")
        if why:
            self._log(spec, "blocked", {}, 0, why)
            raise ModelBlocked(f"{self.alias}: {why}")
        from . import core
        t0 = time.time()
        try:
            r = self.p.generate(self.m["id"], prompt, {"json": False, "timeout": core.call_timeout()})
        except Exception as e:  # noqa: BLE001
            self._log(spec, "error", {}, int((time.time() - t0) * 1000), str(e)[:300])
            if core.cut_off_by_quiet_hours():   # timed out at the cutoff: roll the job back, not a provider failure
                raise core.Stopped("quiet hours began during the call; job rolled back") from e
            raise ModelUnavailable(str(e)[:300]) from e
        self._log(spec, "ok", r.usage, int((time.time() - t0) * 1000), f"nexus forced; redacted={n_red}")
        return r.text, sum(r.usage.get(k, 0) for k in ("input_tokens", "output_tokens"))

    def _check(self, spec, est):
        clear = getattr(self.router.provider_available, "cache_clear", None)
        if clear:
            clear()
        return self.router.check(self.alias, spec, self.project, est, forced=True, approved=False)

    def _log(self, spec, status, usage, latency, reason):
        cost, listp = self.ledger.cost(self.m, usage, self.pcfg.get("tier", "paid")) if usage else (0.0, 0.0)
        self.ledger.record(ts=time.time(), task_id=spec.task_id, project=AIINFRA_PROJECT, workflow="nexus",
                           task_type=spec.task_type, model=self.alias, provider=self.m["provider"],
                           input_tokens=usage.get("input_tokens", 0), output_tokens=usage.get("output_tokens", 0),
                           thinking_tokens=0, cached_tokens=0, context_chars=0, cost_usd=cost, list_cost_usd=listp,
                           latency_ms=latency, status=status, cache_hit=0, prompt_hash="", route_reason=reason[:500])


def load(alias: str, pol: dict = None) -> Model:
    if pol is not None and alias not in pol["allowed_models"]:
        raise ModelBlocked(f"{alias}: not in NEXUS policy.json allowed_models")
    return MockModel(alias) if alias.startswith("mock") else AiInfraModel(alias)


def stats(c, domain: str = None) -> list:
    """Per-model evidence: attempts, pass rate, mean latency, tokens. Feeds selection and the registry view."""
    q = ("SELECT model, COUNT(*) n, AVG(passed) pass_rate, AVG(latency) latency, SUM(tokens) tokens FROM runs "
         + ("WHERE task LIKE ? " if domain else "") + "GROUP BY model ORDER BY pass_rate DESC")
    return [dict(r) for r in c.execute(q, ((domain + "/%",) if domain else ()))]


def choose(c, candidates: list, domain: str = None, min_trials: int = 3) -> str:
    """Untried models are explored first; then best observed pass rate. No model is preferred by name."""
    if not candidates:
        raise ModelBlocked("no healthy allowed model to choose from")
    seen = {s["model"]: s for s in stats(c, domain)}
    for a in candidates:
        if seen.get(a, {}).get("n", 0) < min_trials:
            return a
    return max(candidates, key=lambda a: seen[a]["pass_rate"])


def timed(model: Model, prompt: str, sends_memory: bool = False) -> tuple:
    from .core import call_guard
    call_guard()
    t = time.time()
    text, tokens = model.generate(prompt, sends_memory)
    return text, tokens, time.time() - t
