"""Local web app: the Exposure Atlas (Flask). Binds to 127.0.0.1 by default.

Because the app can start scans, take one-time logins and edit the policy, every
POST carries a per-launch CSRF token (form field or X-CSRF-Token header) and
requests with a foreign Host header are refused (protects against cross-site
requests and DNS rebinding from websites you visit).

Logins and API keys typed here go straight to the running scan in memory. They
are never written to disk, the database or the run log.
"""
from __future__ import annotations

import copy
import json
import os
import secrets
import threading
import time
from typing import Any, Dict, Optional

import yaml
from flask import Flask, Response, abort, flash, jsonify, redirect, render_template, request, url_for

from .. import attack, concierge, graph, suggest
from ..ai import LocalAI
from ..context import CATEGORIES
from ..policy import EXAMPLE_POLICY, KINDS, PolicyError, load_policy, policy_from_dict, save_policy, write_private
from ..report import VERDICT_LABEL, render_html, run_bundle
from ..report import env as report_env
from ..recon import LAWFUL_USE, Investigation, Targets, iso
from ..recon import bundle as case_bundle
from ..recon import evidence_zip
from ..scanner import Scan, profile_name
from ..store import Store

BOOL_FIELDS = ("discovery", "discovery_onion", "use_tor", "render_js", "ai", "breach_lookup", "ocr", "login_prompt")
SNOOZE_DAYS = 7


class WebPrompter:
    """Bridges the scan thread's `ask()` to the browser: the scan blocks until the user answers."""

    def __init__(self, timeout: float = 600):
        self.timeout = timeout
        self._lock = threading.Lock()
        self._event = threading.Event()
        self._prompt: Optional[Dict[str, Any]] = None
        self._answer: Optional[Dict[str, Any]] = None
        self._browser_done = threading.Event()
        self._seq = 0

    def ask(self, prompt: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._seq += 1
            self._prompt = dict(prompt, id=self._seq, since=time.time())
            self._answer = None
            self._event.clear()
            self._browser_done.clear()
        got = self._event.wait(self.timeout)
        with self._lock:
            ans, self._answer, self._prompt = self._answer, None, None
        if not got or not ans:
            return {"method": "skip"} if prompt.get("type") == "login" else {}
        if ans.get("method") == "browser":
            # keep a small "waiting for browser" prompt so the page can show the I'm-done button
            with self._lock:
                self._prompt = {"type": "browser_wait", "host": prompt.get("host"), "id": self._seq}
        return ans

    def answer(self, prompt_id: int, ans: Dict[str, Any]) -> bool:
        with self._lock:
            if not self._prompt or self._prompt.get("id") != prompt_id or self._prompt["type"] == "browser_wait":
                return False
            self._answer = ans
            self._event.set()
            return True

    def browser_done(self) -> bool:
        done = self._browser_done.is_set()
        if done:
            with self._lock:
                if self._prompt and self._prompt.get("type") == "browser_wait":
                    self._prompt = None
        return done

    def mark_browser_done(self) -> None:
        self._browser_done.set()

    def cancel(self) -> None:
        with self._lock:
            self._answer = None
            self._prompt = None
        self._event.set()
        self._browser_done.set()

    def pending(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return dict(self._prompt) if self._prompt else None


def create_app(policy_path: str, store: Optional[Store] = None, allowed_hosts=None) -> Flask:
    app = Flask(__name__)
    app.secret_key = secrets.token_hex(16)
    app.config["CSRF"] = secrets.token_urlsafe(24)
    app.jinja_env.filters["ts"] = report_env().filters["ts"]
    app.jinja_env.filters["utc"] = iso
    app.jinja_env.globals["VERDICT_LABEL"] = VERDICT_LABEL
    st = store or Store()
    scans: Dict[int, Scan] = {}
    prompters: Dict[int, WebPrompter] = {}
    cases: Dict[int, Investigation] = {}
    hosts = set(allowed_hosts or ["127.0.0.1", "localhost", "::1", "[::1]"])

    def load():
        try:
            return load_policy(policy_path), None
        except (PolicyError, yaml.YAMLError, OSError) as e:
            return None, str(e)

    def ctx(**kw):
        kw.setdefault("csrf", app.config["CSRF"])
        kw.setdefault("standalone", False)
        kw.setdefault("css", "")
        return kw

    def latest_run():
        return next((r for r in st.runs(50) if r["status"] in ("done", "stopped")), None)

    def body() -> Dict[str, Any]:
        return request.get_json(silent=True) or request.form.to_dict()

    @app.before_request
    def guard():
        host = (request.host or "").rsplit(":", 1)[0]
        if host not in hosts:
            abort(403)
        if request.method == "POST":
            tok = request.headers.get("X-CSRF-Token") or request.form.get("csrf")
            if not tok or not secrets.compare_digest(tok, app.config["CSRF"]):
                abort(403)

    @app.after_request
    def headers(resp):
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------------------ atlas
    def atlas_data(run_id: int) -> Dict[str, Any]:
        run = st.run(run_id)
        if not run:
            abort(404)
        policy, _ = load()
        findings = st.findings(run_id)
        states = st.task_states(run["profile"])
        tasks = concierge.build_tasks(findings, run.get("mosaic") or {}, policy, states)
        g = graph.build(run, findings, policy)
        slim = lambda t: {k: t.get(k) for k in ("key", "kind", "level", "title", "body", "host", "attr_id",  # noqa: E731
                                                "chain_breaks", "state", "ambiguous")}
        return {"run": run, "findings": findings, "tasks": tasks, "policy": policy,
                "client": {"run": run_id, "graph": g, "tasks": [slim(t) for t in tasks["all"]],
                           "owner": run["owner"]}}

    @app.get("/")
    def home():
        r = latest_run()
        if r:
            return redirect(url_for("atlas_page", run_id=r["id"]))
        policy, err = load()
        return render_template("welcome.html", **ctx(active="atlas", policy=policy, policy_error=err,
                                                       policy_path=policy_path))

    @app.get("/run/<int:run_id>")
    def atlas_page(run_id: int):
        d = atlas_data(run_id)
        n_open = len(d["tasks"]["open"])
        return render_template("atlas.html", **ctx(active="atlas", run=d["run"], tasks=d["tasks"],
                               greeting=concierge.greeting(d["run"]["owner"], n_open),
                               client=json.dumps(d["client"]).replace("</", "<\\/")))

    @app.get("/api/runs/<int:run_id>/graph")
    def api_graph(run_id: int):
        return jsonify(atlas_data(run_id)["client"])

    @app.get("/run/<int:run_id>/findings")
    def findings_page(run_id: int):
        try:
            b = run_bundle(st, run_id)
        except KeyError:
            abort(404)
        return render_template("findings.html", **ctx(active="findings", **b))

    @app.get("/run/<int:run_id>/export.<fmt>")
    def export(run_id: int, fmt: str):
        try:
            b = run_bundle(st, run_id)
        except KeyError:
            abort(404)
        name = f"reconcti-run-{run_id}"
        if fmt == "html":
            return Response(render_html(st, run_id), mimetype="text/html",
                            headers={"Content-Disposition": f"attachment; filename={name}.html"})
        if fmt == "json":
            b["run"].pop("log", None)
            return Response(json.dumps(b, indent=2, default=str), mimetype="application/json",
                            headers={"Content-Disposition": f"attachment; filename={name}.json"})
        if fmt == "pdf":
            from ..pdfreport import scan_pdf
            policy, _ = load()
            ai = None
            if policy and policy.settings.ai:
                ai = LocalAI(policy.settings.ai_url, policy.settings.ai_model, log=lambda m: None, max_calls=1)
            return Response(scan_pdf(st, run_id, ai=ai), mimetype="application/pdf",
                            headers={"Content-Disposition": f"attachment; filename={name}.pdf"})
        abort(404)

    # ------------------------------------------------------------ one-click decisions
    @app.post("/api/rule")
    def api_rule():
        """Allow or forbid one site for one piece of data, from a task card or the atlas."""
        b = body()
        run_id, attr_id, host, side = int(b.get("run", 0)), b.get("attr", ""), (b.get("host") or "").lower(), b.get("side")
        if side not in ("allow", "block") or not host:
            abort(400)
        policy, err = load()
        if not policy:
            return jsonify({"ok": False, "error": err}), 400
        attrs = [attr_id] if attr_id else sorted({f["attr_id"] for f in st.findings(run_id) if f["host"] == host})
        changed = 0
        for aid in attrs:
            try:
                suggest.toggle(policy, aid, host, side, True)
            except KeyError:
                continue
            verdict = "expected" if side == "allow" else "violation"
            changed += st.override_verdict(run_id, aid, host, verdict,
                                           f"{'allowed' if side == 'allow' else 'forbidden'} in the app")
            st.set_task(profile_name(policy), f"decide:{aid}:{host}", "done")
        save_policy(policy, policy_path)
        return jsonify({"ok": True, "changed": changed,
                        "message": f"{'Allowed' if side == 'allow' else 'Forbidden'} {host}. Saved to your rules."})

    @app.post("/api/task")
    def api_task():
        b = body()
        key, action, run_id = b.get("key", ""), b.get("action", ""), int(b.get("run", 0) or 0)
        run = st.run(run_id) if run_id else latest_run()
        if not run or not key:
            abort(400)
        prof = run["profile"]
        if action == "reopen":
            st.clear_task(prof, key)
        elif action == "snooze":
            st.set_task(prof, key, "snoozed", time.time() + SNOOZE_DAYS * 86400)
        elif action in ("done", "not_you"):
            st.set_task(prof, key, action)
            if action == "not_you":
                parts = key.split(":", 2)
                if len(parts) == 3:
                    st.override_verdict(run["id"], parts[1], parts[2], "not_you", "marked not me in the app")
        else:
            abort(400)
        return jsonify({"ok": True})

    @app.get("/request")
    def request_page():
        run_id = request.args.get("run", type=int)
        host = (request.args.get("host") or "").lower()
        law = "ccpa" if request.args.get("law") == "ccpa" else "gdpr"
        run = st.run(run_id) if run_id else None
        if not run:
            abort(404)
        fs = [f for f in st.findings(run_id) if f["host"] == host and f["verdict"] in ("violation", "unexpected")]
        if not fs:
            fs = [f for f in st.findings(run_id) if f["host"] == host]
        letter = concierge.removal_request(run["owner"], host, fs, law)
        return render_template("request.html", **ctx(active="atlas", run=run, host=host, law=law, letter=letter,
                                                      findings=fs))

    @app.post("/api/ask")
    def api_ask():
        q = (body().get("q") or "").strip()[:500]
        run = latest_run()
        if not run or not q:
            return jsonify({"answer": "Run a scan first, then ask about it."})
        d = atlas_data(run["id"])
        policy = d["policy"]
        if policy and policy.settings.ai:
            ai = LocalAI(policy.settings.ai_url, policy.settings.ai_model, log=lambda m: None, max_calls=1)
            out = ai.text(concierge.ASK_PROMPT.format(summary=concierge.summarise(run, d["findings"], d["tasks"]),
                                                      question=q))
            if out:
                return jsonify({"answer": out.strip(), "source": f"local AI ({policy.settings.ai_model})"})
        return jsonify({"answer": concierge.answer_without_ai(q, run, d["findings"], d["tasks"]),
                        "source": "rules (no AI)"})

    # ------------------------------------------------------------ scans
    @app.get("/scan")
    def scan_page():
        policy, err = load()
        run_id = request.args.get("run", type=int)
        return render_template("scan.html", **ctx(active="scan", policy=policy, policy_error=err,
                               s=policy.settings if policy else None, run_id=run_id,
                               running=bool(run_id and run_id in scans and scans[run_id].run_id)))

    @app.post("/scan")
    def scan_start():
        policy, err = load()
        if not policy:
            flash(err or "policy error")
            return redirect(url_for("scan_page"))
        p = copy.deepcopy(policy)
        s = p.settings
        for f in BOOL_FIELDS:
            setattr(s, f, request.form.get(f) == "on")
        s.depth = max(0, min(6, request.form.get("depth", type=int, default=s.depth)))
        s.max_pages = max(1, min(2000, request.form.get("max_pages", type=int, default=s.max_pages)))
        prov = request.form.get("search_provider")
        if prov in ("duckduckgo", "brave", "searxng"):
            s.search_provider = prov
        extra = [u.strip() for u in (request.form.get("extra") or "").splitlines()
                 if u.strip().startswith(("http://", "https://"))]
        for u in [u.strip() for u in (request.form.get("logins") or "").splitlines()
                  if u.strip().startswith(("http://", "https://"))]:
            p.logins.append({"url": u, "method": "browser"})
        prompter = WebPrompter(timeout=max(120, s.login_timeout + 60))
        started = threading.Event()

        def on_start(rid: int) -> None:
            scans[rid] = scan
            prompters[rid] = prompter
            started.set()

        s.brain = "auto" if request.form.get("brain") == "on" else "off"
        hunt = request.form.get("mode") == "hunt"
        goal = (request.form.get("goal") or "").strip()[:300]
        scan = Scan(p, store=st, log=lambda m: None, extra_urls=extra, on_start=on_start,
                    ask=prompter.ask, browser_done=prompter.browser_done, hunt=hunt, goal=goal)

        def work():
            try:
                scan.run()
            except Exception:
                pass  # the failure is recorded in the run log
            finally:
                prompter.cancel()
                started.set()

        threading.Thread(target=work, daemon=True).start()
        started.wait(30)
        return redirect(url_for("scan_page", run=scan.run_id))

    @app.post("/scan/<int:run_id>/stop")
    def scan_stop(run_id: int):
        sc = scans.get(run_id)
        if sc:
            sc.stop_event.set()
            if run_id in prompters:
                prompters[run_id].cancel()
        if request.is_json or request.headers.get("X-CSRF-Token"):
            return jsonify({"ok": bool(sc)})
        flash("Stopping after the current batch of pages…", "ok")
        return redirect(url_for("scan_page", run=run_id))

    @app.get("/api/runs/<int:run_id>")
    def api_run(run_id: int):
        run = st.run(run_id)
        if not run:
            abort(404)
        pr = prompters.get(run_id)
        return jsonify({"id": run_id, "status": run["status"], "log": (run.get("log") or "")[-20000:],
                        "stats": run.get("stats"), "prompt": pr.pending() if pr and run["status"] == "running" else None})

    @app.post("/api/runs/<int:run_id>/answer")
    def api_answer(run_id: int):
        pr = prompters.get(run_id)
        b = body()
        if not pr:
            abort(404)
        ans: Dict[str, Any]
        if "value" in b:
            ans = {"value": str(b.get("value") or "")}
        else:
            m = b.get("method")
            if m not in ("browser", "form", "skip"):
                abort(400)
            ans = {"method": m}
            if m == "form":
                ans.update(username=str(b.get("username") or ""), password=str(b.get("password") or ""))
        ok = pr.answer(int(b.get("id", 0)), ans)
        return jsonify({"ok": ok})

    @app.post("/api/runs/<int:run_id>/browser-done")
    def api_browser_done(run_id: int):
        pr = prompters.get(run_id)
        if not pr:
            abort(404)
        pr.mark_browser_done()
        return jsonify({"ok": True})

    @app.get("/history")
    def history():
        return render_template("history.html", **ctx(active="history", runs=st.runs(100), cases=st.cases(100)))

    # ------------------------------------------------------------ recon (people and organisations other than you)
    @app.get("/recon")
    def recon_page():
        policy, _ = load()
        s = policy.settings if policy else None
        return render_template("recon.html", **ctx(active="recon", cases=st.cases(30), lawful=LAWFUL_USE,
                                                     provider=(s.search_provider if s else "duckduckgo")))

    @app.post("/recon")
    def recon_start():
        f = request.form
        t = Targets.from_dict({"title": f.get("title", ""), "goal": f.get("goal", ""), "people": f.get("people", ""),
                               "orgs": f.get("orgs", ""), "keywords": f.get("keywords", ""),
                               "emails": f.get("emails", ""), "usernames": f.get("usernames", ""),
                               "phones": f.get("phones", ""), "sites": f.get("sites", "")})
        if t.is_empty():
            flash("Give at least one person, organisation, keyword, email, username or phone number.")
            return redirect(url_for("recon_page"))
        if f.get("lawful") != "on":
            flash("Tick the box to confirm you have a lawful reason for this search.")
            return redirect(url_for("recon_page"))
        policy, _ = load()
        s = copy.deepcopy(policy.settings) if policy else None
        from ..policy import Settings
        s = s or Settings()
        s.max_pages = max(5, min(1000, f.get("max_pages", type=int, default=80)))
        s.depth = max(0, min(4, f.get("depth", type=int, default=s.depth)))
        s.ocr = f.get("ocr") == "on"
        s.render_js = f.get("render_js") == "on"
        s.brain = "auto" if f.get("brain") == "on" else "off"
        if f.get("search_provider") in ("duckduckgo", "brave", "searxng"):
            s.search_provider = f.get("search_provider")
        started = threading.Event()

        def on_start(cid: int) -> None:
            cases[cid] = inv
            started.set()

        inv = Investigation(t, s, store=st, log=lambda m: None, search=f.get("mode", "search") == "search",
                            on_start=on_start)

        def work():
            try:
                inv.run()
            except Exception:
                pass  # recorded in the case log
            finally:
                started.set()

        threading.Thread(target=work, daemon=True).start()
        started.wait(30)
        if inv.case_id is None:
            flash("Recon could not start.")
            return redirect(url_for("recon_page"))
        return redirect(url_for("case_page", case_id=inv.case_id))

    @app.get("/recon/<int:case_id>")
    def case_page(case_id: int):
        try:
            b = case_bundle(st, case_id)
        except KeyError:
            abort(404)
        return render_template("case.html", **ctx(active="recon", **b))

    @app.get("/api/recon/<int:case_id>")
    def api_case(case_id: int):
        c = st.case(case_id)
        if not c:
            abort(404)
        return jsonify({"id": case_id, "status": c["status"], "log": (c.get("log") or "")[-20000:],
                        "stats": c.get("stats")})

    @app.post("/recon/<int:case_id>/stop")
    def case_stop(case_id: int):
        inv = cases.get(case_id)
        if inv:
            inv.stop_event.set()
        return jsonify({"ok": bool(inv)})

    @app.get("/recon/<int:case_id>/<what>")
    def case_export(case_id: int, what: str):
        if not st.case(case_id):
            abort(404)
        name = f"reconcti-case-{case_id}"
        if what == "report.pdf":
            from ..pdfreport import case_pdf
            return Response(case_pdf(st, case_id), mimetype="application/pdf",
                            headers={"Content-Disposition": f"attachment; filename={name}.pdf"})
        if what == "evidence.zip":
            from ..pdfreport import case_pdf
            return Response(evidence_zip(st, case_id, case_pdf(st, case_id)), mimetype="application/zip",
                            headers={"Content-Disposition": f"attachment; filename={name}-evidence.zip"})
        if what == "export.json":
            b = case_bundle(st, case_id)
            b["case"].pop("log", None)
            return Response(json.dumps({"case": b["case"], "evidence": b["evidence"]}, indent=2, default=str),
                            mimetype="application/json",
                            headers={"Content-Disposition": f"attachment; filename={name}.json"})
        abort(404)

    @app.get("/help")
    def help_page():
        return render_template("help.html", **ctx(active="help", policy_path=policy_path))

    # ------------------------------------------------------------ rules
    @app.get("/rules")
    def rules_page():
        text = EXAMPLE_POLICY
        if os.path.exists(policy_path):
            with open(policy_path, encoding="utf-8") as f:
                text = f.read()
        policy, err = load()
        sugg = suggest.suggestions(policy) if policy else {}
        return render_template("rules.html", **ctx(active="rules", text=text, policy=policy, policy_error=err,
                               policy_path=policy_path, categories=CATEGORIES, kinds=KINDS, sugg=sugg, error=None))

    @app.post("/rules")
    def rules_save():
        text = request.form.get("yaml", "")
        try:
            policy_from_dict(yaml.safe_load(text) or {})
        except (PolicyError, yaml.YAMLError) as e:
            policy, err = load()
            return render_template("rules.html", **ctx(active="rules", text=text, policy=policy, policy_error=err,
                                   policy_path=policy_path, categories=CATEGORIES, kinds=KINDS,
                                   sugg=suggest.suggestions(policy) if policy else {}, error=f"Not saved: {e}"))
        write_private(policy_path, text)
        flash("Rules saved.", "ok")
        return redirect(url_for("rules_page"))

    @app.post("/api/rules/toggle")
    def api_toggle():
        b = body()
        policy, err = load()
        if not policy:
            return jsonify({"ok": False, "error": err}), 400
        side = b.get("side")
        if side not in ("allow", "block"):
            abort(400)
        on = b.get("on") in (True, "true", "1", 1, "on")
        try:
            suggest.toggle(policy, b.get("attr", ""), b.get("rule", ""), side, on)
        except KeyError:
            abort(404)
        save_policy(policy, policy_path)
        a = policy.attribute(b.get("attr", ""))
        return jsonify({"ok": True, "expected": a.expected, "forbidden": a.forbidden})

    # ------------------------------------------------------------ tools
    @app.get("/attack")
    def attack_page():
        q = (request.args.get("q") or "").strip()
        results = []
        if q:
            kb = attack.kb()
            ql = q.lower()
            for tid, t in kb.techniques.items():
                if tid.lower() == ql or tid.lower().startswith(ql + ".") or ql in (t["name"] or "").lower():
                    results.append(t)
            results.sort(key=lambda t: t["id"])
            results = results[:60]
        return render_template("attack.html", **ctx(active="attack", kb=attack.kb().describe(), q=q, results=results))

    @app.post("/attack/update")
    def attack_update():
        src = request.form.get("source", "github")
        try:
            attack.update("taxii" if src == "taxii" else "github")
            attack.load()
            flash("ATT&CK updated: " + attack.kb().describe(), "ok")
        except Exception as e:
            flash(f"Update failed: {e.__class__.__name__}: {e}")
        return redirect(url_for("attack_page"))

    @app.route("/pwcheck", methods=["GET", "POST"])
    def pwcheck_page():
        result = None
        if request.method == "POST":
            pw = request.form.get("password", "")
            if pw:
                from ..pwcheck import pwned_count
                try:
                    result = {"count": pwned_count(pw)}
                except Exception as e:
                    result = {"error": f"{e.__class__.__name__}: could not reach the Pwned Passwords API"}
            pw = None
        return render_template("pwcheck.html", **ctx(active="pwcheck", result=result))

    return app
