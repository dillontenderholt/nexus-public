"""Read-only live dashboard: python3 -m nexus dashboard [--db PATH] [--port 8770; 0 = any free port]. Binds 127.0.0.1 only.

Every request opens the database with mode=ro, so it is safe to point at a running experiment. Pages: / (health,
identities, experiments, knowledge), /lesson/ID (origin, evidence, history, recall decisions, attribution),
/exp/ID (per-family condition comparison), /api (JSON). Plain tables, auto-refresh 15 s: accuracy over looks."""
from __future__ import annotations

import html
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import experiment, inspection

CSS = ("body{font:14px/1.45 -apple-system,system-ui,sans-serif;margin:24px;color:#1a1a1a;max-width:1200px}"
       "table{border-collapse:collapse;margin:8px 0 20px}td,th{border-bottom:1px solid #ddd;padding:4px 10px;text-align:left;"
       "vertical-align:top}th{background:#f4f4f4}.bad{color:#b00020;font-weight:600}.ok{color:#0a7a2f}.muted{color:#777}"
       "pre{background:#f6f6f6;padding:8px;overflow:auto;max-height:300px}h2{margin-top:28px}")


def esc(x) -> str:
    return html.escape("" if x is None else str(x))


def table(rows: list, cols: list) -> str:
    if not rows:
        return '<p class="muted">none</p>'
    head = "".join(f"<th>{esc(c)}</th>" for c in cols)
    body = "".join("<tr>" + "".join(f"<td>{r.get(c, '') if isinstance(r.get(c), _Raw) else esc(r.get(c, ''))}</td>" for c in cols) + "</tr>"
                   for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


class _Raw(str):
    """Already-escaped HTML (links)."""


def link(href: str, text) -> _Raw:
    return _Raw(f'<a href="{esc(href)}">{esc(text)}</a>')


def counts(d: dict) -> str:
    return " · ".join(f"{k} {v}" for k, v in d.items() if not isinstance(v, list)) or "none"


def ago(ts) -> str:
    return "-" if not ts else f"{int((time.time() - ts) // 60)} min ago"


def page(title: str, body: str, db: str) -> str:
    return (f"<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=15><title>{esc(title)}</title><style>{CSS}</style>"
            f'<p class=muted><a href="/">NEXUS</a> · read-only · {esc(db)} · {time.strftime("%H:%M:%S")}</p><h1>{esc(title)}</h1>{body}')


def home(c, db, stop_file) -> str:
    h, kh = inspection.health(c, stop_file), inspection.knowledge_health(c)
    a = h["audit"]
    status = (f'<p>Audit chain: <span class="{"ok" if a["intact"] else "bad"}">{"intact" if a["intact"] else "BROKEN at seq " + str(a["first_bad_seq"])}'
              f'</span> ({a["entries"]} entries) · STOP switch: <span class="{"bad" if h["stop_switch"] else "ok"}">{"ON" if h["stop_switch"] else "off"}</span>'
              f' · jobs: {esc(counts(h["jobs"]))} · open circuits: <span class="{"bad" if h["open_circuits"] else "ok"}">'
              f'{esc([x["model"] for x in h["open_circuits"]]) if h["open_circuits"] else "none"}</span></p>')
    exps = [{**e, "jobs": counts(e["jobs"]), "id": link(f"/exp/{e['id']}", e["id"]), "updated": ago(e["updated"]),
             "models": ", ".join(f"{m}: {v['calls']} calls, {v['tokens']} tok, {v['mean_latency_s']}s" for m, v in e.get("models", {}).items()),
             "conditions": ", ".join(f"{k} {v}" for k, v in e["conditions"].items()),
             "errors": "; ".join(str(x)[:80] for x in e["errors"])} for e in inspection.experiments(c)]
    ls = [{**l, "id": link(f"/lesson/{l['id']}", l["id"]), "issues": ", ".join(l["issues"]),
           "verified": "yes" if l["verified"] else "NO", "used_in": len(l["used_in"]),
           "shared_as": ",".join(map(str, l["shared_as"]))} for l in inspection.lessons(c)]
    w = inspection.workload(c)
    when = lambda t: time.strftime("%m-%d %H:%M", time.localtime(t)) if t else "-"
    ticks = [{"started": when(t["started"]), "finished": when(t["finished"]) if t["finished"] else "NOT FINISHED",
              "seconds": t.get("seconds", ""), "calls": t.get("calls_charged", ""), "jobs": t.get("jobs", ""),
              "stopped_by": t.get("stopped_by") or "", "queued_after": t.get("queued", "")} for t in w["recent_ticks"]]
    e, m = w["estimate"], w["measured_24h"]
    work = (f"<h2>Workload</h2><p>Estimate (worst case): at most {e['max_calls']} model calls left (~{e['max_seconds'] // 60} min of model time)"
            + (f", at most {e['ticks_needed_at_current_limits']} tick(s) at current limits" if e["ticks_needed_at_current_limits"] else "")
            + f" · pending replications: {esc([x['proposal'] for x in w['pending_replications']] or 'none')}</p>"
            + f"<p>Measured, last 24 h: {m['solver_calls']} solver calls + {m['judge_calls']} judge calls, {m['tokens']} tokens, "
              f"{m['model_seconds']} s; ticks charged {m['calls_charged_by_ticks']} calls (worst case, includes failed calls)</p>"
            + table([{"experiment": k, **v} for k, v in w["remaining"].items()], ["experiment", "queued", "running", "blocked", "max_calls"])
            + "<h3>Recent ticks</h3>" + table(ticks, ["started", "finished", "seconds", "calls", "jobs", "stopped_by", "queued_after"])
            + "<h3>Errors, last 24 h</h3>" + table(w["errors_24h"], ["jobs", "error"]))
    return page("NEXUS", status + work
                + "<h2>Identities</h2>" + table(h["identities"], ["id", "name", "model"])
                + "<h2>Experiments</h2><p class=muted>first-try passes per condition; runs, not causal claims</p>"
                + table(exps, ["id", "progress", "jobs", "conditions", "models", "updated", "errors"])
                + f"<h2>Knowledge</h2><p>{esc(counts(kh))} · domains: {esc(', '.join(kh['domains']))}</p>"
                + table(ls, ["id", "owner", "domain", "origin", "verified", "status", "shared_as", "shown", "passed_when_shown", "used_in", "issues"])
                + '<p class=muted>"passed_when_shown" is not evidence that the lesson helped; see a lesson\'s attribution.</p>'
                + "<h2>Credibility</h2>" + table(h["credibility"], ["identity", "domain", "passes", "fails"])
                + "<h2>Proposals</h2>" + table(h["proposals"], ["id", "author", "title", "status"]), db)


def lesson_page(c, mid, db) -> str:
    d = inspection.lesson_detail(c, mid)
    att = d["attribution"]
    est = [{**e, "by_task": json.dumps(e["by_task"])} for e in att["estimates"]]
    att_html = (table(est, ["model", "context", "pairs", "helped", "hurt", "effect", "p", "p_holm", "verdict", "heterogeneous", "by_task"])
                if att["identified"] else
                f'<p class=bad>Not identified: no clean paired contrast (this lesson was never shown and withheld on the same cases with '
                f'everything else equal; {att["confounded_comparisons"]} confounded comparisons). Plan an ablation to measure it.</p>')
    return page(f"Lesson {mid}", table([d], ["owner", "domain", "origin", "verified", "status", "experiment", "promoted_from", "shared_as", "issues"])
                + f"<h2>Evidence</h2><pre>{esc(json.dumps(d['evidence'], indent=1))}</pre><h2>Text</h2><pre>{esc(d['text'])}</pre>"
                + "<h2>History (audit)</h2>" + table([{**h, "ts": time.strftime("%Y-%m-%d %H:%M", time.localtime(h["ts"]))} for h in d["history"]],
                                                     ["seq", "ts", "actor", "action", "data"])
                + f"<h2>Usage</h2><p>shown on {d['shown']} first attempts in {esc(d['used_in'])}; naive pass rate when shown "
                  f"{esc(att['naive']['pass_rate_when_shown'])} (not causal)</p>"
                + "<h2>Attribution (paired, clean contrasts only)</h2>" + att_html
                + "<h2>Selector decisions</h2>" + table(d["recall_decisions"][-50:], ["experiment", "task", "score", "reason", "passed"]), db)


def exp_page(c, exp_id, db) -> str:
    rep = experiment.report(c, exp_id)
    rows = []
    for fam, s in rep["families"].items():
        flat = {k: v for k, v in s.items() if not isinstance(v, dict)}
        if flat:
            rows.append({"family": fam, "condition": "memory (global)", **{k.replace("memory", "treat"): v for k, v in flat.items()}})
        rows += [{"family": fam, "condition": k, **v} for k, v in s.items() if isinstance(v, dict)]
    cols = ["family", "condition", "baseline_first", "treat_first", "p_treat_better", "p_treat_worse", "pairs_helped", "pairs_misled",
            "baseline_after_retry", "treat_after_retry", "retrieval_precision"]
    return page(f"Experiment {exp_id}", f"<p>learn: {esc(rep['learn'])}</p>" + table(rows, cols)
                + "<p class=muted>Paired fresh cases; p = one-sided Fisher on first tries. Exploratory unless pre-registered.</p>", db)


def make_server(db: str, port: int = 8770, stop_file=None) -> ThreadingHTTPServer:
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            port = self.server.server_address[1]
            if self.headers.get("Host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
                self.send_error(403, "unexpected Host header")   # DNS-rebinding guard: only direct local access
                return
            c = None
            try:
                c = inspection.connect_ro(db)
                p = self.path.rstrip("/")
                if p.startswith("/lesson/"):
                    body, ctype = lesson_page(c, int(p.split("/")[2]), db), "text/html"
                elif p.startswith("/exp/"):
                    body, ctype = exp_page(c, p.split("/", 2)[2], db), "text/html"
                elif p == "/api":
                    body = json.dumps({"health": inspection.health(c, stop_file), "knowledge": inspection.knowledge_health(c),
                                       "experiments": inspection.experiments(c), "workload": inspection.workload(c)}, default=str, indent=1)
                    ctype = "application/json"
                else:
                    body, ctype = home(c, db, stop_file), "text/html"
                code = 200
            except Exception as e:  # noqa: BLE001 - shown to the operator, never hidden
                body, ctype, code = f"<pre>{esc(repr(e))}</pre>", "text/html", 500
            finally:
                if c is not None:
                    c.close()
            data = body.encode()
            self.send_response(code); self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

        def log_message(self, *a):
            pass

    return ThreadingHTTPServer(("127.0.0.1", port), H)


def serve(db: str, port: int = 8770, stop_file=None) -> None:
    srv = make_server(db, port, stop_file)
    print(f"NEXUS dashboard (read-only) on http://127.0.0.1:{srv.server_address[1]}/  db={db}", flush=True)
    srv.serve_forever()
