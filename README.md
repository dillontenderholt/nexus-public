# Nexus

A Python research system that asks: **can an AI model reuse a lesson that has been independently verified, and when does that backfire?**

One AI identity solves a task. If an independent checker confirms the solution, it is stored as a lesson. A second identity then
tries related tasks with and without that lesson, on the same hidden test cases, so the two can be compared fairly.

## Main result

First-try success on tasks that share an unstated date format (Llama 3.1 8B, running locally):

| Run | Without the lesson | With the lesson | p (one-sided Fisher) |
|---|---|---|---|
| Original (E4c) | 0/12 | **9/12** | 1.7e-4 |
| Replication, new identity and fresh cases | 0/12 | **11/12** | 4.8e-6 |

**Limits:** this is one small model, one type of task and 12 attempts per group. After one retry with feedback, models without the
lesson often catch up, so the gain is mostly in getting it right the first time. Lessons about money and lab-volume formats mostly did not transfer,
and showing every lesson for every task sometimes made results worse. See [docs/RESULTS.md](docs/RESULTS.md), including what failed.

## Try it

Needs Python 3.9+. On macOS, use Python from Homebrew, python.org or Apple (the sandbox blocks versions installed inside your
home folder, such as pyenv or conda). On Linux, install [bubblewrap](https://github.com/containers/bubblewrap). No packages, API keys or
network access needed. The built-in `mock` model is a scripted stand-in that shows how the system works; **its scores are not research results.**

```bash
python3 -m nexus init --model mock        # create two identities
python3 -m nexus experiment --trials 1    # learn, share, then compare with and without lessons
python3 -m nexus audit                    # check that the audit log is intact
python3 -m nexus dashboard                # read-only page at http://127.0.0.1:8770
python3 -m unittest discover tests        # the full offline test suite (several minutes)
```

Real models are called through a separate local model router that is not included here, so the numbers above can't be reproduced
from this repository alone. Tests that need the router are skipped. To connect your own model, add a `Model` subclass in `nexus/models.py`.

## How it works

1. **Learn.** A model writes code for a task. The checker runs it on fresh hidden cases that the model never sees.
2. **Share.** Only solutions that pass become lessons other identities can use.
3. **Compare.** Each task is tried with and without lessons on the same cases.
4. **Decide.** A good result only files a proposal. A person can accept it once it has been replicated; skipping that needs an explicit, logged override.

| File | Purpose |
|---|---|
| `nexus/tasks.py`, `tasks_e9.py` | Task families, trusted answers and hidden-case generators |
| `nexus/sandbox.py` | Runs generated code in isolation and scores it |
| `nexus/experiment.py` | Plans, runs and reports experiments |
| `nexus/core.py` | Identities, lessons, jobs, proposals and the stop switch |
| `nexus/db.py` | SQLite storage and the hash-chained audit log |
| `nexus/retrieval.py`, `applicability.py` | Ways of choosing which lessons to show |
| `nexus/attribution.py` | Measures whether a specific lesson caused an improvement |
| `policy.json` | Limits that only a person edits |

## Safety

- Generated code runs in a separate process with no network and with time, memory and output limits: Seatbelt on macOS, bubblewrap
  on Linux. If neither is available, Nexus refuses to run it, unless you turn the sandbox off with `NEXUS_SANDBOX=weak`. Don't.
- Expected answers never enter the sandbox, so generated code can't fake a pass.
- The audit log is hash-chained, so changed entries are detectable. Catching a complete rewrite needs a copy of the anchor log kept elsewhere.
- The dashboard is read-only and only listens on your own machine. It has no login, so other users of the same computer can open it.
- Databases record your computer's name. Don't publish them; `.gitignore` excludes them.

This is a research project, not a hardened security product. The macOS sandbox blocks known dangerous
actions rather than everything by default, and still allows reading some system files. On Linux, the memory limit is per process.
Don't use it to run code you believe is malicious.

## License

[MIT](LICENSE)
