"""Command line interface.

    reconcti init                 guided setup: writes your exposure policy
    reconcti scan                 one scan with your policy (flags override settings)
    reconcti watch --every 24h    repeat scans and print only what is new
    reconcti web                  Exposure Atlas web app at http://127.0.0.1:8777
    reconcti demo                 run the built-in synthetic-persona demo/benchmark
    reconcti recon --org ... --name ...   investigate others from public pages (evidence, PDF)
    reconcti runs | show N | report N [--format pdf]
    reconcti cases | case N
    reconcti attack update|status|lookup
    reconcti tor-check | pwcheck
"""
from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
import time
import webbrowser
from typing import List, Optional

from . import __version__, attack
from .policy import (EXAMPLE_POLICY, Attribute, Policy, PolicyError, Settings, load_policy,
                     save_policy, write_private)
from .store import Store, home_dir

BANNER = r"""
                              _____ _______ _____
 _ __ ___  ___ ___  _ __    / ____|__   __|_   _|
| '__/ _ \/ __/ _ \| '_ \  | |       | |    | |
| | |  __/ (_| (_) | | | | | |____   | |   _| |_
|_|  \___|\___\___/|_| |_|  \_____|  |_|  |_____|  v{v}
   personal exposure intelligence · your data, judged by your rules
"""

COLORS = {"compromise": "\033[91m", "violation": "\033[33m", "unexpected": "\033[93m",
          "expected": "\033[32m", "not_you": "\033[90m"}
RESET = "\033[0m"


def c(verdict: str, text: str) -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text
    return COLORS.get(verdict, "") + text + RESET


def default_policy_path() -> str:
    return os.environ.get("RECONCTI_POLICY") or os.path.join(home_dir(), "policy.yaml")


# ------------------------------------------------------------------ init (guided mode)

def ask(prompt: str, default: str = "") -> str:
    v = input(f"{prompt}{f' [{default}]' if default else ''}: ").strip()
    return v or default


def yes(prompt: str, default: bool = False) -> bool:
    v = input(f"{prompt} ({'Y/n' if default else 'y/N'}): ").strip().lower()
    return default if not v else v.startswith("y")


def cmd_init(a) -> int:
    path = a.policy
    if a.example:
        if os.path.exists(path) and not a.force:
            print(f"[!] {path} exists; use --force to overwrite")
            return 1
        write_private(path, EXAMPLE_POLICY)
        print(f"[+] example policy written to {path}. Edit it, then run: reconcti scan")
        return 0
    if os.path.exists(path) and not a.force:
        if not sys.stdin.isatty() or not yes(f"A policy already exists at {path}. Replace it", False):
            print(f"[!] kept {path}; use --force to replace it, or -p to write another file")
            return 1
    print(BANNER.format(v=__version__))
    print("Guided setup. You will list your own details and, for each, where it is fine to see it\n"
          "and where it must never appear. Rules can be a domain (uni.ac.uk), a URL glob\n"
          "(uni.ac.uk/staff/*), category:<paste|breach|data_broker|forum|social|code|academic|news|onion>, or *.\n")
    owner = ask("Your name (as it appears online)")
    attrs: List[Attribute] = [Attribute("name", "name",
                                        [owner] + _split(ask("Other spellings of your name (comma-separated)", "")))]
    prompts = [("email", "Email addresses"), ("phone", "Phone numbers"), ("username", "Usernames / handles"),
               ("dob", "Date of birth (YYYY-MM-DD)"), ("address", "Home address"), ("employer", "Employer"),
               ("national_id", "National ID / passport / NI number")]
    for kind, label in prompts:
        vals = _split(ask(f"{label} to watch (comma-separated, blank to skip)", ""))
        for i, v in enumerate(vals):
            aid = f"{kind}{i + 1}" if len(vals) > 1 else kind
            attrs.append(Attribute(aid, kind, [v]))
    print("\nOptional: things to watch that are not personal details (blank to skip).")
    kws = _split(ask("Keywords or code names (project names, internal words; comma-separated)", ""))
    if kws:
        attrs.append(Attribute("keywords", "keyword", kws))
    pats = _split(ask("Patterns: your IP range as cidr:1.2.3.0/24, your domain as lookalike:example.com, "
                      "or a regex (comma-separated)", ""))
    if pats:
        attrs.append(Attribute("patterns", "pattern", pats))
    topic = ask("A topic to watch, e.g. your organisation's name", "")
    if topic:
        near = _split(ask("  ...when it appears near which words", "breach, leak, hacked, ransomware, dump, for sale"))
        attrs.append(Attribute("topic", "topic", [topic], near=near))
    about = ask("One line about you (job, town, interests). Helps the built-in AI tell namesakes apart", "")
    draft = Policy(owner=owner, attributes=attrs, path=path)
    _choose_rules(draft)
    attrs = draft.attributes
    sites = _split(ask("Sites to crawl directly (comma-separated URLs, .onion allowed)", ""))
    st = Settings()
    st.discovery = yes("Search the web for your details (DuckDuckGo)?", True)
    st.use_tor = yes("Use Tor for .onion sites (Tor must run on 127.0.0.1:9050)?", False)
    st.discovery_onion = st.use_tor and yes("Search the Ahmia onion index too?", True)
    st.brain = "auto" if yes("Use the built-in AI (runs on this computer, ~90 MB download once)?", True) else "off"
    st.ai = yes("Also ask an Ollama model for a second opinion (needs Ollama installed)?", False)
    p = Policy(owner=owner, attributes=attrs, sites=sites, settings=st, path=path, about=about)
    save_policy(p, path)
    print(f"\n[+] policy saved to {path} (owner-only permissions). Next: reconcti scan   or   reconcti web")
    return 0


def _choose_rules(p: Policy) -> None:
    """Show suggested allow/block places per attribute and let the user pick by number."""
    from .suggest import suggestions
    sug = suggestions(p)
    print("\nNow, for each item: where is it fine to see it, and where must it never appear?\n"
          "Suggestions are places people COMMONLY allow or block; pick what fits you.")
    for a in p.attributes:
        sg = sug[a.id]
        if a.kind == "employer":
            a.expected, a.forbidden = ["*"], []
            continue
        shown = a.values[0] if a.kind in ("name", "email", "username", "employer") else a.kind
        print(f"\n== {a.id}: {shown}")
        if sg["allow"]:
            for i, it in enumerate(sg["allow"], 1):
                mark = "x" if it["rule"] in sg["default_allow"] or it["group"] == "yours" else " "
                print(f"   [{mark}] a{i:<2} {it['label']:<32} {it['why']}")
            pick = ask("   Allow which? (e.g. a1,a3; Enter = the [x] ones; 'none')", "")
            if pick.strip().lower() == "none":
                a.expected = []
            elif pick.strip():
                idx = [int(x.strip().lstrip("aA")) for x in pick.split(",") if x.strip().lstrip("aA").isdigit()]
                a.expected = [sg["allow"][i - 1]["rule"] for i in idx if 0 < i <= len(sg["allow"])]
            else:
                a.expected = [it["rule"] for it in sg["allow"]
                              if it["rule"] in sg["default_allow"] or it["group"] == "yours"]
            extra = _split(ask("   Other places it is fine (domains or URL globs, comma-separated)", ""))
            a.expected += [e for e in extra if e not in a.expected]
        for i, it in enumerate(sg["block"], 1):
            mark = "x" if it["rule"] in sg["default_block"] else " "
            print(f"   [{mark}] b{i:<2} {it['label']:<32} {it['why']}")
        pick = ask("   Block which? (e.g. b1,b2; Enter = the [x] ones)", "")
        if pick.strip():
            idx = [int(x.strip().lstrip("bB")) for x in pick.split(",") if x.strip().lstrip("bB").isdigit()]
            a.forbidden = [sg["block"][i - 1]["rule"] for i in idx if 0 < i <= len(sg["block"])]
        else:
            a.forbidden = list(sg["default_block"])


def _split(s: str) -> List[str]:
    return [x.strip() for x in s.split(",") if x.strip()]


# ------------------------------------------------------------------ scan / watch

def _apply_overrides(p: Policy, a) -> None:
    s = p.settings
    for f in ("depth", "max_pages", "workers"):
        v = getattr(a, f, None)
        if v is not None:
            setattr(s, f, v)
    for flag, field in (("discover", "discovery"), ("onion_search", "discovery_onion"), ("tor", "use_tor"),
                        ("ai", "ai"), ("js", "render_js"), ("breach_lookup", "breach_lookup"), ("ocr", "ocr")):
        if getattr(a, flag, False):
            setattr(s, field, True)
    if getattr(a, "no_discover", False):
        s.discovery = False
    if getattr(a, "ignore_robots", False):
        s.respect_robots = False
    if getattr(a, "ai_model", None):
        s.ai_model = a.ai_model
    if getattr(a, "site", None):
        p.sites = list(p.sites) + a.site
    if getattr(a, "search", None):
        s.search_provider = a.search
    if getattr(a, "breach_provider", None):
        s.breach_provider = a.breach_provider
    if getattr(a, "no_login", False):
        s.login_prompt = False
    if getattr(a, "no_brain", False):
        s.brain = "off"
    for u in getattr(a, "login", None) or []:
        p.logins.append({"url": u, "method": "browser"})


def terminal_ask(prompt: dict) -> dict:
    """Interactive answers for logins and API keys. Nothing typed here is saved."""
    if not sys.stdin.isatty():
        return {"method": "skip"}
    if prompt["type"] == "api_key":
        print(f"\n[?] {prompt['label']} needed (get one at {prompt['where']}; or set {prompt['env']}).")
        v = getpass.getpass("    Paste it (hidden; used for this run only, blank to skip): ")
        return {"value": v}
    if prompt["type"] == "login":
        print(f"\n[?] {prompt['host']} needs a login to see more ({prompt['url']}).")
        if prompt.get("strict_tos"):
            print("    Note: this platform's terms forbid automated access even with your own account; "
                  "your account could be restricted.")
        print("    [b] open a browser window and log in yourself (recommended; MFA works, password never seen)")
        print("    [c] type a username and password for this run only (simple login forms)")
        print("    [s] skip this site")
        choice = (input("    Choice [b/c/s]: ").strip().lower() or "b")[:1]
        if choice == "b":
            print("    A browser window will open. Log in, then come back here; the scan continues by itself "
                  "once the login form is gone.")
            return {"method": "browser"}
        if choice == "c":
            user = input("    Username/email: ").strip()
            pw = getpass.getpass("    Password (hidden, not saved): ")
            return {"method": "form", "username": user, "password": pw}
        return {"method": "skip"}
    return {}


def _scan_once(a, quiet: bool = False) -> int:
    from .scanner import Scan
    p = load_policy(a.policy)
    _apply_overrides(p, a)
    store = Store()
    log = (lambda m: None) if quiet else print
    rid = Scan(p, store=store, log=log, update_attack=not a.offline,
               ask=None if quiet else terminal_ask, hunt=bool(getattr(a, "hunt", False)),
               goal=getattr(a, "goal", "") or "", hunt_rounds=getattr(a, "rounds", 5) or 5).run()
    return rid


def cmd_hunt(a) -> int:
    """Agent-style search: plan queries, rank results with the built-in AI, follow the best leads."""
    a.hunt = True
    if a.max_pages is None:
        a.max_pages = 80
    rid = _scan_once(a)
    print_run(Store(), rid, show_all=getattr(a, "all", False))
    return 0


def cmd_ai(a) -> int:
    from . import brain
    if a.action == "setup":
        if a.from_dir:
            import shutil
            dest = brain.home_models()
            os.makedirs(dest, exist_ok=True)
            for n in brain.SHA:
                src = os.path.join(a.from_dir, n) if os.path.exists(os.path.join(a.from_dir, n)) else \
                    os.path.join(a.from_dir, "onnx", n)
                shutil.copy(src, os.path.join(dest, n))
        else:
            brain.download()
    if not brain.deps_ok():
        print("[!] missing packages: pip install onnxruntime tokenizers numpy")
        return 1
    b = brain.Brain.get(allow_download=a.action == "setup")
    if not b:
        print("[-] built-in AI not set up yet. It downloads itself on the first scan, or run: reconcti ai setup")
        return 1
    print(f"[+] built-in AI ready: {brain.MODEL_NAME} at {brain.home_models()} (self-test passed, runs offline)")
    if a.action == "test" and a.text:
        cat, sc = b.page_category(a.text)
        print(f"    page type: {cat or 'unsure'} ({sc:.2f})")
    return 0


def print_run(store: Store, rid: int, show_all: bool = False, new_only: bool = False) -> None:
    run = store.run(rid)
    fs = store.findings(rid)
    st = run.get("stats") or {}
    mo = run.get("mosaic") or {}
    print(f"\n=== run #{rid} · {run['owner']} · {run['status']} · mosaic risk {mo.get('score', 0)}/100 ===")
    shown = 0
    for f in fs:
        if new_only and not f["is_new"]:
            continue
        if not show_all and f["verdict"] in ("expected", "not_you"):
            continue
        shown += 1
        tag = c(f["verdict"], f"[{f['verdict'].upper():>10}]")
        new = " NEW" if f["is_new"] else ""
        print(f"{tag} {f['severity']:>3}  {f['attr_id']:<16} {f['url']}{new}")
        print(f"              {f['reasons'][0]}")
        if f["actions"]:
            print(f"              -> {f['actions'][0]}")
    if not shown:
        print("  nothing to act on" + (" (new)" if new_only else ""))
    hidden = sum(1 for f in fs if f["verdict"] == "expected")
    if hidden and not show_all:
        print(c("expected", f"  ({hidden} expected exposure(s) hidden; --all to list them)"))
    for ch in mo.get("chains", [])[:5]:
        flag = " (from allowed exposures only)" if ch["only_expected"] else ""
        print(c("violation", f"  mosaic: {ch['title']}{flag}"))
        print(f"          break it by removing {'/'.join(ch['break_by']['kinds'])} from "
              f"{', '.join(ch['break_by']['remove'][:3])}")
    if st.get("gone"):
        print(f"  {st['gone']} finding(s) from run #{st.get('previous_run')} are gone")


def cmd_scan(a) -> int:
    try:
        rid = _scan_once(a)
    except PolicyError as e:
        print(f"[!] {e}")
        return 2
    store = Store()
    print_run(store, rid, show_all=a.all)
    from .report import write_html, write_json
    if a.html:
        print(f"[+] HTML report: {write_html(store, rid, a.html)}")
    if a.json:
        print(f"[+] JSON report: {write_json(store, rid, a.json)}")
    return 0


def parse_interval(s: str) -> int:
    m = re.fullmatch(r"(\d+)\s*([smhd]?)", s.strip().lower())
    if not m:
        raise argparse.ArgumentTypeError("use e.g. 30m, 6h, 1d")
    n, u = int(m.group(1)), m.group(2) or "s"
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[u]


def cmd_watch(a) -> int:
    store = Store()
    print(f"[*] watching with {a.policy}; every {a.every}s. Ctrl+C to stop.")
    print("    Tip: for cron use:  reconcti watch --once   (e.g. '0 8 * * * reconcti watch --once')")
    while True:
        try:
            rid = _scan_once(a, quiet=not a.verbose)
            run = store.run(rid)
            new = (run.get("stats") or {}).get("new", 0)
            stamp = time.strftime("%Y-%m-%d %H:%M")
            if new:
                print(c("compromise", f"[{stamp}] {new} NEW exposure(s) in run #{rid}"))
                print_run(store, rid, new_only=True)
                _notify(f"reconCTI: {new} new exposure(s)")
            else:
                print(f"[{stamp}] run #{rid}: nothing new")
        except PolicyError as e:
            print(f"[!] {e}")
            return 2
        except Exception as e:
            print(f"[!] run failed: {e.__class__.__name__}: {e}")
        if a.once:
            return 0
        try:
            time.sleep(a.every)
        except KeyboardInterrupt:
            return 0


def _notify(msg: str) -> None:
    """Best-effort desktop notification (Linux notify-send / macOS osascript)."""
    import shutil
    import subprocess
    try:
        if shutil.which("notify-send"):
            subprocess.run(["notify-send", "reconCTI", msg], timeout=5, check=False)
        elif shutil.which("osascript"):
            subprocess.run(["osascript", "-e", f'display notification "{msg}" with title "reconCTI"'],
                           timeout=5, check=False)
    except Exception:
        pass


# ------------------------------------------------------------------ misc commands

def cmd_runs(a) -> int:
    runs = Store().runs(a.limit)
    if not runs:
        print("no runs yet")
    for r in runs:
        st = r.get("stats") or {}
        vc = st.get("verdicts") or {}
        print(f"#{r['id']:<4} {time.strftime('%Y-%m-%d %H:%M', time.localtime(r['started']))}  {r['profile']:<14} "
              f"{r['status']:<8} pages {st.get('pages', 0):<4} "
              f"C{vc.get('compromise', 0)} V{vc.get('violation', 0)} U{vc.get('unexpected', 0)} "
              f"E{vc.get('expected', 0)}  mosaic {(r.get('mosaic') or {}).get('score', '-')}  new {st.get('new', 0)}")
    return 0


def cmd_show(a) -> int:
    store = Store()
    if not store.run(a.run):
        print("no such run")
        return 1
    print_run(store, a.run, show_all=a.all)
    return 0


def cmd_report(a) -> int:
    from .report import write_html, write_json
    store = Store()
    if not store.run(a.run):
        print("no such run")
        return 1
    out = a.out or f"reconcti-run-{a.run}.{a.format}"
    if a.format == "pdf":
        from .pdfreport import scan_pdf, write
        ai = None
        if a.ai:
            from .ai import LocalAI
            try:
                s = load_policy(a.policy).settings
                url, model = s.ai_url, a.ai_model or s.ai_model
            except (PolicyError, OSError, ValueError):
                url, model = Settings().ai_url, a.ai_model or Settings().ai_model
            ai = LocalAI(url, model, log=print)
        path = write(out, scan_pdf(store, a.run, ai=ai))
    else:
        path = write_json(store, a.run, out) if a.format == "json" else write_html(store, a.run, out)
    print(f"[+] {path}")
    if a.open and a.format == "html":
        webbrowser.open("file://" + os.path.abspath(path))
    return 0


def cmd_recon(a) -> int:
    """Investigate people or an organisation other than you, from public pages."""
    from .recon import LAWFUL_USE, Investigation, Targets
    t = Targets.from_dict({"title": a.title or "", "goal": a.goal or "", "people": a.name, "orgs": a.org,
                           "keywords": a.keyword, "emails": a.email, "usernames": a.username, "phones": a.phone,
                           "sites": a.site})
    if t.is_empty():
        print("[!] give at least one target: --name, --org, --keyword, --email, --username or --phone")
        return 2
    try:
        s = load_policy(a.policy).settings
    except (PolicyError, OSError, ValueError):
        s = Settings()
    for f in ("depth", "workers"):
        if getattr(a, f, None) is not None:
            setattr(s, f, getattr(a, f))
    s.max_pages = a.max_pages
    s.ocr = s.ocr or a.ocr
    s.render_js = s.render_js or a.js
    if a.no_brain:
        s.brain = "off"
    if a.search:
        s.search_provider = a.search
    print(f"[i] {LAWFUL_USE}")
    store = Store()
    inv = Investigation(t, s, store=store, log=print if a.verbose else _quiet_log, search=not a.no_search,
                        rounds=a.rounds)
    cid = inv.run()
    print_case(store, cid)
    _export_case(store, cid, a)
    return 0


def _quiet_log(msg: str) -> None:
    if msg.startswith(("[!]", "[x]", "[*] hunt round", "[✔]")):
        print(msg)


def print_case(store: Store, cid: int, limit: int = 40) -> None:
    from .recon import bundle, iso
    b = bundle(store, cid)
    case, ev = b["case"], b["evidence"]
    st = case.get("stats") or {}
    print(f"\n=== case #{cid}: {case['title']} ({case['status']}) ===")
    print(f"{st.get('pages', 0)} pages read, {len(ev)} with targets on {len(b['sites'])} site(s)\n")
    for host, evs in b["sites"]:
        print(f"{host}  [{evs[0].get('category') or 'other'}]")
        for e in evs[:6]:
            names = ", ".join(m.get("value", m["target"]) for m in e["matched"])
            print(f"   {e['n_targets']} target(s)  {e['url']}")
            print(f"      read {iso(e['fetched'])}  sha256 {(e.get('sha256') or '-')[:16]}...  {names}")
        if len(evs) > 6:
            print(f"   ... and {len(evs) - 6} more page(s)")
        limit -= 1
        if limit <= 0:
            print("... more sites in the PDF / JSON export")
            break
    if st.get("targets_missing"):
        print(f"\nnot found: {', '.join(st['targets_missing'])}")


def _export_case(store: Store, cid: int, a) -> None:
    import json as _json
    from .recon import bundle, evidence_zip
    if getattr(a, "pdf", None):
        from .pdfreport import case_pdf, write
        print(f"[+] PDF report: {write(a.pdf, case_pdf(store, cid))}")
    if getattr(a, "json", None):
        b = bundle(store, cid)
        b["case"].pop("log", None)
        with open(a.json, "w", encoding="utf-8") as f:
            _json.dump({"case": b["case"], "evidence": b["evidence"]}, f, indent=2, default=str)
        print(f"[+] JSON: {a.json}")
    if getattr(a, "zip", None):
        from .pdfreport import case_pdf
        with open(a.zip, "wb") as f:
            f.write(evidence_zip(store, cid, case_pdf(store, cid)))
        print(f"[+] evidence pack: {a.zip}")


def cmd_cases(a) -> int:
    from .recon import iso
    cases = Store().cases(a.limit)
    if not cases:
        print("no Recon cases yet (reconcti recon --help)")
    for c_ in cases:
        st = c_.get("stats") or {}
        print(f"#{c_['id']:<4} {iso(c_['started'])}  {c_['status']:<8} pages {st.get('pages', 0):<4} "
              f"evidence {st.get('evidence', 0):<4} {c_['title']}")
    return 0


def cmd_case(a) -> int:
    store = Store()
    if not store.case(a.case):
        print("no such case")
        return 1
    print_case(store, a.case)
    _export_case(store, a.case, a)
    return 0


def cmd_web(a) -> int:
    from .web.app import create_app
    attack.load()
    app = create_app(a.policy, allowed_hosts=None if a.host in ("127.0.0.1", "localhost") else [a.host, "127.0.0.1", "localhost"])
    url = f"http://{'127.0.0.1' if a.host == '0.0.0.0' else a.host}:{a.port}/"
    print(BANNER.format(v=__version__))
    print(f"[+] dashboard: {url}   (Ctrl+C to stop)")
    if a.host not in ("127.0.0.1", "localhost"):
        print("[!] listening beyond localhost: anyone who can reach this port can see your findings")
    if a.open:
        webbrowser.open(url)
    serve(app, a.host, a.port)
    return 0


def serve(app, host: str, port: int) -> None:
    """Serve the local web interface (threaded; one user on this computer)."""
    from werkzeug.serving import make_server
    srv = make_server(host, port, app, threaded=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def cmd_attack(a) -> int:
    if a.action == "update":
        idx = attack.update(a.source)
        print(f"[+] updated: ATT&CK v{idx.get('version')} with {len(idx['techniques'])} techniques ({a.source})")
        return 0
    kb = attack.load()
    if a.action == "status":
        print(kb.describe())
        return 0
    q = (a.query or "").lower()
    for tid, t in sorted(kb.techniques.items()):
        if tid.lower() == q or tid.lower().startswith(q + ".") or (q and q in t["name"].lower()):
            print(f"{tid:<10} {t['name']}  [{', '.join(t['tactics'])}]  {t['url']}")
    return 0


def cmd_tor(a) -> int:
    from .fetch import check_tor
    s = Settings()
    if a.proxy:
        s.tor_proxy = a.proxy
    r = check_tor(s)
    if r is True:
        print("[+] Tor is working: traffic exits through the Tor network")
        return 0
    if r is False:
        print("[!] the proxy answered but traffic is NOT exiting through Tor")
    else:
        print(f"[!] cannot reach {s.tor_proxy}. Install and start Tor (e.g. 'sudo apt install tor', or the Tor Browser's "
              "proxy on port 9150 with --proxy socks5h://127.0.0.1:9150)")
    return 1


def cmd_pwcheck(a) -> int:
    from .pwcheck import pwned_count
    pw = getpass.getpass("Password to check (not shown, never sent): ")
    if not pw:
        return 1
    n = pwned_count(pw)
    if n:
        print(c("compromise", f"[!] seen {n:,} times in breaches. Stop using it everywhere."))
    else:
        print(c("expected", "[+] not found in known breaches (that does not make it strong)"))
    return 0


def cmd_demo(a) -> int:
    from . import demo
    from .scanner import Scan
    demo.setup()
    p = demo.demo_policy(os.path.join(home_dir(), "demo-policy.yaml"))
    if a.ai:
        p.settings.ai = True
    from . import ocr
    p.settings.ocr = bool(ocr.available()) and not a.no_ocr
    store = Store(os.path.join(home_dir(), "demo.db"))
    with demo.DemoServer() as srv:
        print(f"[*] demo sites running locally (port {srv.port}); nothing leaves this machine")
        print(f"[*] OCR: {'on (' + ocr.available() + ')' if p.settings.ocr else 'off (pip install rapidocr_onnxruntime to try it)'}"
              f" · login: the demo logs in to its fake members site with a fake account")
        rid = Scan(p, store=store, log=print if a.verbose else (lambda m: None), update_attack=False,
                   fetcher_hook=demo.router_hook(srv.port), ask=demo.demo_ask).run()
    print_run(store, rid, show_all=True)
    sc = demo.score(store.findings(rid), with_login=True, with_ocr=p.settings.ocr)
    print(f"\n=== ground truth: {sc['correct']}/{sc['judged']} verdicts correct; "
          f"{len(sc['missed'])} labelled exposure(s) not found ===")
    for r in sc["rows"]:
        if not r["ok"]:
            print(f"  wrong: {r['attr']} @ {r['where']}: expected {r['truth']}, got {r['got']}")
    for m in sc["missed"]:
        print(f"  missed: {m[0]} @ {m[1]}")
    print(f"v1-style alerts (every match = 'leaked'): {sc['v1_alerts']}   "
          f"v2 actionable alerts: {sc['v2_alerts']}   expected exposures kept quiet: {sc['expected_silenced']}")
    from .report import write_html
    out = a.html or os.path.join(os.getcwd(), "reconcti-demo-report.html")
    write_html(store, rid, out)
    print(f"[+] HTML report: {out}")
    if a.web:
        from .web.app import create_app
        app = create_app(p.path, store=store)
        print("[+] dashboard: http://127.0.0.1:8777/   (Ctrl+C to stop)")
        serve(app, "127.0.0.1", 8777)
    return 0


# ------------------------------------------------------------------ parser

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="reconcti", description="Context-aware exposure intelligence from passive reconnaissance. Run 'reconcti COMMAND --help' for a command's options.")
    ap.add_argument("--version", action="version", version=f"reconCTI {__version__}")
    ap.add_argument("-p", "--policy", default=default_policy_path(), help="policy file (default: %(default)s)")
    sub = ap.add_subparsers(dest="cmd")

    s = sub.add_parser("init", help="guided setup of your exposure policy")
    s.add_argument("--example", action="store_true", help="write a commented example instead of asking")
    s.add_argument("--force", action="store_true", help="replace an existing policy without asking")
    s.set_defaults(fn=cmd_init)

    def scan_flags(x):
        x.add_argument("--site", action="append", help="extra URL to crawl (repeatable)")
        x.add_argument("--depth", type=int)
        x.add_argument("--max-pages", dest="max_pages", type=int)
        x.add_argument("--workers", type=int)
        x.add_argument("--discover", action="store_true", help="search the web for your values")
        x.add_argument("--no-discover", action="store_true")
        x.add_argument("--onion-search", action="store_true", help="search Ahmia's onion index")
        x.add_argument("--tor", action="store_true", help="fetch .onion sites through Tor")
        x.add_argument("--js", action="store_true", help="render JavaScript pages with Playwright")
        x.add_argument("--ai", action="store_true", help="double-check findings with a local Ollama model")
        x.add_argument("--ai-model")
        x.add_argument("--breach-lookup", action="store_true", help="ask XposedOrNot about your emails")
        x.add_argument("--ignore-robots", action="store_true", help="only for sites you own or may test")
        x.add_argument("--offline", action="store_true", help="do not refresh ATT&CK data")
        x.add_argument("--ocr", action="store_true", help="read text in images and scanned PDFs")
        x.add_argument("--search", choices=["duckduckgo", "brave", "searxng"], help="search provider for discovery")
        x.add_argument("--breach-provider", dest="breach_provider", choices=["xposedornot", "hibp"])
        x.add_argument("--login", action="append", help="login page of a site to scan with your own account")
        x.add_argument("--no-login", action="store_true", help="never ask to log in")
        x.add_argument("--no-brain", dest="no_brain", action="store_true", help="don't use the built-in local AI")

    s = sub.add_parser("scan", help="run one scan")
    scan_flags(s)
    s.add_argument("--all", action="store_true", help="also list expected exposures")
    s.add_argument("--html", help="write an HTML report to this path")
    s.add_argument("--json", help="write a JSON report to this path")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("hunt", help="search the web for what you watch, AI-ranked, following the best leads")
    scan_flags(s)
    s.add_argument("goal", nargs="?", default="", help='optional plain-language goal, e.g. "Acme staff data for sale"')
    s.add_argument("--rounds", type=int, default=5, help="search rounds (default 5)")
    s.add_argument("--all", action="store_true")
    s.set_defaults(fn=cmd_hunt)

    s = sub.add_parser("ai", help="built-in local AI: status | setup [--from DIR] | test TEXT")
    s.add_argument("action", choices=["status", "setup", "test"])
    s.add_argument("text", nargs="?")
    s.add_argument("--from", dest="from_dir", help="install the model from a folder (offline machines)")
    s.set_defaults(fn=cmd_ai)

    s = sub.add_parser("watch", help="scan repeatedly and report only new exposures")
    scan_flags(s)
    s.add_argument("--every", type=parse_interval, default=parse_interval("24h"), help="interval, e.g. 6h (default 24h)")
    s.add_argument("--once", action="store_true", help="one cycle (for cron/systemd timers)")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=cmd_watch)

    s = sub.add_parser("web", help="start the local dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8777)
    s.add_argument("--open", action="store_true", help="open the browser")
    s.set_defaults(fn=cmd_web)

    s = sub.add_parser("demo", help="run the synthetic-persona demo and score it against ground truth")
    s.add_argument("--web", action="store_true", help="then open the dashboard on the demo results")
    s.add_argument("--ai", action="store_true")
    s.add_argument("--no-ocr", action="store_true")
    s.add_argument("--html")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("runs", help="list past runs")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(fn=cmd_runs)
    s = sub.add_parser("show", help="print a run's findings")
    s.add_argument("run", type=int)
    s.add_argument("--all", action="store_true")
    s.set_defaults(fn=cmd_show)
    s = sub.add_parser("report", help="export a run as HTML, JSON or PDF")
    s.add_argument("run", type=int)
    s.add_argument("--format", choices=["html", "json", "pdf"], default="html")
    s.add_argument("--out")
    s.add_argument("--open", action="store_true")
    s.add_argument("--ai", action="store_true", help="PDF: let a local Ollama model write the mitigation plan")
    s.add_argument("--ai-model")
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("recon", help="investigate people or an organisation (not you) from public pages")
    s.add_argument("--name", action="append", default=[], help="a person's name (repeatable)")
    s.add_argument("--org", action="append", default=[], help="an organisation or company (repeatable)")
    s.add_argument("--keyword", action="append", default=[], help="a word or phrase, e.g. a project name")
    s.add_argument("--email", action="append", default=[])
    s.add_argument("--username", action="append", default=[], help="a handle used online")
    s.add_argument("--phone", action="append", default=[])
    s.add_argument("--site", action="append", default=[], help="a page to start from (repeatable)")
    s.add_argument("--goal", help="what you are looking for, in a sentence (ranks pages by meaning)")
    s.add_argument("--title", help="a name for this case")
    s.add_argument("--max-pages", dest="max_pages", type=int, default=80)
    s.add_argument("--depth", type=int)
    s.add_argument("--workers", type=int)
    s.add_argument("--rounds", type=int, default=5, help="search rounds (default 5)")
    s.add_argument("--no-search", action="store_true", help="only read the --site pages and their links")
    s.add_argument("--search", choices=["duckduckgo", "brave", "searxng"])
    s.add_argument("--ocr", action="store_true", help="read text in images and scanned PDFs")
    s.add_argument("--js", action="store_true", help="render JavaScript pages with Playwright")
    s.add_argument("--no-brain", dest="no_brain", action="store_true", help="don't use the built-in local AI")
    s.add_argument("--pdf", help="write the evidence report (PDF) to this path")
    s.add_argument("--json", help="write the evidence records (JSON) to this path")
    s.add_argument("--zip", help="write the evidence pack (PDF, JSON, page copies, checksums) to this path")
    s.add_argument("-v", "--verbose", action="store_true", help="print every page as it is read")
    s.set_defaults(fn=cmd_recon)
    s = sub.add_parser("cases", help="list Recon cases")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(fn=cmd_cases)
    s = sub.add_parser("case", help="print a Recon case; export it with --pdf/--json/--zip")
    s.add_argument("case", type=int)
    s.add_argument("--pdf")
    s.add_argument("--json")
    s.add_argument("--zip")
    s.set_defaults(fn=cmd_case)

    s = sub.add_parser("attack", help="MITRE ATT&CK data: update | status | lookup <query>")
    s.add_argument("action", choices=["update", "status", "lookup"])
    s.add_argument("query", nargs="?")
    s.add_argument("--source", choices=["github", "taxii"], default="github")
    s.set_defaults(fn=cmd_attack)

    s = sub.add_parser("tor-check", help="check that the Tor SOCKS proxy works")
    s.add_argument("--proxy")
    s.set_defaults(fn=cmd_tor)
    s = sub.add_parser("pwcheck", help="check a password against breaches (k-anonymity)")
    s.set_defaults(fn=cmd_pwcheck)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    if not getattr(a, "fn", None):
        print(BANNER.format(v=__version__))
        ap.print_help()
        print("\nNew here? Try:  reconcti demo --web    then   reconcti init")
        return 0
    try:
        return int(a.fn(a) or 0)
    except KeyboardInterrupt:
        print("\n[!] interrupted")
        return 130
