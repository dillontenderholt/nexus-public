"""Isolated execution + independent evaluation of generated code.

Isolation (macOS): Seatbelt profile via sandbox-exec. No network (incl. localhost), no reads under
/Users, /Volumes, /Applications, /etc, keychains or other temp dirs, no signals, no system services (clipboard, app launching), writes only to its own temp dir, exec only of the
Python framework; plus rlimits, empty env, -I, timeout. Memory: Darwin ignores rlimits, so the parent polls the
child's physical footprint (libproc) every 20 ms and kills it above NEXUS_SANDBOX_MEM_MB (default 512): rss_exceeded.
Linux: bubblewrap (--unshare-all, read-only system dirs). If no jail exists, evaluation refuses
to run unless NEXUS_SANDBOX=weak (CI only, where solutions are our own mock code).

Evaluator independence: the untrusted child receives only the calls, never the expected values,
and returns repr()s. Expected values come from the trusted reference in this (parent) process, so
code that patches builtins/json/print inside the child cannot forge a pass."""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from .core import Stopped
from .tasks import TASKS, fresh_cases, registry

READY = "NEXUS-RUNNER-READY"


class JailFailed(Stopped):
    """The jail never started the runner (e.g. sandbox-exec inside another sandbox: `sandbox_apply: Operation not
    permitted`). Nothing ran, so nothing may be scored: a Stopped, so the worker requeues the job without spending an attempt."""

RUNNER = r'''
import json, resource, sys
sys.stdout.write("NEXUS-RUNNER-READY\n"); sys.stdout.flush()   # before any untrusted code: its absence means the jail failed
resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
try:   # enforced on Linux; Darwin refuses or ignores it, where the parent's footprint watchdog applies
    resource.setrlimit(resource.RLIMIT_AS, (int(sys.argv[2]) << 20, int(sys.argv[2]) << 20))
except (ValueError, OSError):
    pass
fn, calls = sys.argv[1], json.load(open("calls.json"))
out, g = [], {}
try:
    exec(compile(open("solution.py").read(), "solution.py", "exec"), g)
    f = g[fn]
except BaseException as e:
    print(json.dumps({"import_error": repr(e)[:200]})); sys.exit()
for args in calls:
    try:
        v = f(*args); out.append({"r": repr(v)[:300], "t": type(v).__name__})
    except BaseException as e:
        out.append({"err": repr(e)[:200]})
sys.stdout.write("\n" + json.dumps({"results": out}) + "\n")
'''

PY = os.path.realpath(sys.executable)
MEM_MB = int(os.environ.get("NEXUS_SANDBOX_MEM_MB", 512))
OUT_CAP = 4 << 20   # bytes kept per output stream; more than this and the child is killed
_libproc = None


def footprint(pid: int):
    """Darwin: bytes of physical footprint (counts compressed memory, unlike RSS); None elsewhere or if gone."""
    global _libproc
    if platform.system() != "Darwin":
        return None
    import ctypes
    _libproc = _libproc or ctypes.CDLL("/usr/lib/libproc.dylib")
    buf = ctypes.create_string_buffer(256)
    if _libproc.proc_pid_rusage(ctypes.c_int(pid), 0, buf) != 0:   # flavor 0 = rusage_info_v0
        return None
    return int.from_bytes(buf.raw[72:80], "little")                # ri_phys_footprint


def jail() -> str:
    if platform.system() == "Darwin" and shutil.which("sandbox-exec"):
        return "seatbelt"
    if shutil.which("bwrap"):
        return "bwrap"
    if os.environ.get("NEXUS_SANDBOX") == "weak":
        return "weak"
    raise RuntimeError("no sandbox available (install bubblewrap); set NEXUS_SANDBOX=weak only for trusted CI code")


def _seatbelt(d: str) -> str:
    fw = PY.split("/Python.framework/")[0] + "/Python.framework" if "/Python.framework/" in PY else str(Path(PY).parent.parent)
    return f'''(version 1)
(allow default)
(deny network*)
(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath "/private/var/root") (subpath "/Library/Keychains")
  (subpath "/private/tmp") (subpath "/private/var/folders") (subpath "/Applications") (subpath "/private/etc"))
(allow file-read* (subpath "{d}"))
(deny file-write*)
(allow file-write* (subpath "{d}") (literal "/dev/null"))
(deny process-exec)
(allow process-exec (subpath "{fw}"))
(deny process-fork)
(deny signal)
(deny mach-lookup)
(deny mach-register)
(deny ipc-posix*)
(deny ipc-sysv*)
(deny appleevent-send)
(deny iokit-open)'''


def _cmd(kind: str, d: str, fn: str) -> list:
    base = [PY, "-I", "runner.py", fn, str(MEM_MB)]
    if kind == "seatbelt":
        Path(d, "p.sb").write_text(_seatbelt(d))
        return ["sandbox-exec", "-f", os.path.join(d, "p.sb")] + base
    if kind == "bwrap":  # verified in CI (Ubuntu); run the Isolation tests on any new host
        ro = [x for p in ("/usr", "/lib", "/lib64", "/bin", "/etc/alternatives") for x in ("--ro-bind-try", p, p)]
        return ["bwrap", *ro, "--bind", d, d, "--chdir", d, "--unshare-all", "--die-with-parent",
                "--proc", "/proc", "--dev", "/dev", "--clearenv", "--remount-ro", "/"] + [sys.executable, "-I", "runner.py", fn, str(MEM_MB)]
    return base


def _drain(stream, buf: bytearray, full: threading.Event) -> None:
    """Read a child's pipe up to OUT_CAP: untrusted output must never fill this process's memory."""
    while chunk := stream.read1(1 << 16):
        if len(buf) + len(chunk) > OUT_CAP:
            full.set(); return
        buf += chunk


def run_calls(code: str, fn: str, calls: list, timeout: float = 10) -> dict:
    with tempfile.TemporaryDirectory() as d:
        d = os.path.realpath(d)
        Path(d, "solution.py").write_text(code)
        Path(d, "calls.json").write_text(json.dumps(calls))
        Path(d, "runner.py").write_text(RUNNER)
        p = subprocess.Popen(_cmd(jail(), d, fn), cwd=d, env={}, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        out, err, full = bytearray(), bytearray(), threading.Event()
        readers = [threading.Thread(target=_drain, args=(s, b, full), daemon=True) for s, b in ((p.stdout, out), (p.stderr, err))]
        for t in readers:
            t.start()
        end, cap = time.monotonic() + timeout, MEM_MB << 20
        why = None
        while not why and any(t.is_alive() for t in readers):   # until both pipes close, incl. any held by a grandchild
            readers[0].join(0.02)
            why = ("output_exceeded" if full.is_set() else "rss_exceeded" if (footprint(p.pid) or 0) > cap
                   else "TimeoutExpired" if time.monotonic() > end else None)
        if not why:   # pipes closed: the child should be exiting
            try:
                p.wait(max(0.1, end - time.monotonic()))
            except subprocess.TimeoutExpired:
                why = "TimeoutExpired"
        why = "output_exceeded" if full.is_set() else why
        if why:   # kill the whole group: anything it spawned would otherwise hold the pipe (and memory) open
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):   # already gone (Darwin reports a zombie group as EPERM)
                pass
            p.wait()
        for t in readers:
            t.join(2)
        p.stdout.close(); p.stderr.close()
        if why:
            return {"import_error": why}
        out, err = out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
        if not out.startswith(READY):   # written before the solution is read, so a solution cannot fake this path
            raise JailFailed(f"sandbox ({jail()}) did not start the runner, exit {p.returncode}: {err.strip()[-300:] or 'no stderr'}. "
                             "Nothing was scored. A sandbox cannot start inside another one (e.g. an agent's restricted shell): "
                             "run NEXUS outside it. Do not set NEXUS_SANDBOX=weak to get around this.")
        try:
            got = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError, RecursionError) as e:
            return {"import_error": type(e).__name__}
        ok = isinstance(got, dict) and ("import_error" in got or isinstance(got.get("results"), list)
                                        and all(isinstance(r, dict) for r in got["results"]))
        return got if ok else {"import_error": "bad output"}


def expected(name: str, calls: list) -> list:
    """Trusted: reference solutions are repo code, run in-process."""
    g = {}
    exec(registry()[name]["ref"], g)
    return [{"r": repr(v)[:300], "t": type(v).__name__} for v in (g[name](*a) for a in calls)]


def extract_code(text: str) -> str:
    m = re.search(r"```(?:python)?\n(.*?)```", text, re.S)
    return (m.group(1) if m else text).strip()


def _check(code, name, calls):
    got = run_calls(code, name, [list(a) for a in calls])
    exp = expected(name, calls)
    if "import_error" in got:
        return [False] * len(calls), [{"err": got["import_error"]}] * len(calls), exp
    res = got.get("results", [])
    if len(res) != len(calls):   # truncated/forged output counts as failure
        return [False] * len(calls), [{"err": "bad output"}] * len(calls), exp
    return [r == e for r, e in zip(res, exp)], res, exp


def evaluate(name: str, code: str, seed, rich: bool = False) -> dict:
    """Pass = all fresh hidden cases correct. Feedback reveals only fixed cases: the designated feedback case,
    plus (rich=True, E6b) the task's fixed `examples`, never the random hidden cases."""
    calls = fresh_cases(name, seed)
    ok, _, _ = _check(code, name, calls)
    fb = registry()[name]["feedback"]
    fok, fgot, fexp = _check(code, name, [fb])
    shown = ", ".join(repr(a) for a in fb)
    feedback = None if fok[0] else f"expected {name}({shown}) == {fexp[0]['r']}, got {fgot[0].get('r', fgot[0].get('err'))}"
    if rich and registry()[name].get("examples"):
        xs = registry()[name]["examples"]
        xok, xgot, xexp = _check(code, name, xs)
        more = [f"expected {name}({', '.join(repr(a) for a in x)}) == {e['r']}, got {g.get('r', g.get('err'))}"
                for x, ok, g, e in zip(xs, xok, xgot, xexp) if not ok]
        if more:
            feedback = "; ".join(([feedback] if feedback else []) + more)
    return {"passed": all(ok), "hidden_passed": sum(ok), "hidden_total": len(ok), "feedback": feedback, "jail": jail()}
