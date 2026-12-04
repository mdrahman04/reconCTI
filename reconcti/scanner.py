"""One scan: keys -> discover -> crawl -> (log in where needed, crawl again) -> detect -> classify
-> judge -> (AI) -> mosaic -> store -> diff."""
from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from . import attack
from .ai import LocalAI, review
from .auth import LOGIN_PATH, LoginManager
from .context import classify
from .crawler import crawl
from .detect import Detector
from .discovery import breach_lookup, discover
from .engine import VERDICT_ORDER, judge_page
from .fetch import Fetcher, Page
from .mosaic import analyse
from .policy import Policy
from .store import Store
from .assist import Assist

Ask = Callable[[Dict[str, Any]], Dict[str, Any]]

KEY_INFO = {
    "brave": ("Brave Search API key", "https://api-dashboard.search.brave.com", "BRAVE_API_KEY"),
    "hibp": ("Have I Been Pwned API key", "https://haveibeenpwned.com/API/Key", "HIBP_API_KEY"),
}


def profile_name(policy: Policy) -> str:
    if policy.path:
        return os.path.splitext(os.path.basename(policy.path))[0]
    return policy.owner


class Scan:
    def __init__(self, policy: Policy, store: Optional[Store] = None, log: Callable[[str], None] = print,
                 update_attack: bool = True, extra_urls: Optional[List[str]] = None,
                 on_start: Optional[Callable[[int], None]] = None,
                 fetcher_hook: Optional[Callable[[Fetcher], None]] = None,
                 ask: Optional[Ask] = None, browser_done: Optional[Callable[[], bool]] = None,
                 hunt: bool = False, goal: str = "", search_fn: Optional[Callable] = None,
                 hunt_rounds: int = 5):
        self.policy = policy
        self.store = store or Store()
        self._log = log
        self.update_attack = update_attack
        self.extra_urls = extra_urls or []
        self.stop_event = threading.Event()
        self.run_id: Optional[int] = None
        self.on_start = on_start
        self.fetcher_hook = fetcher_hook
        self.ask = ask
        self.browser_done = browser_done
        self._keys: Dict[str, str] = {}      # API keys for this run only; never stored or logged
        self.hunt = hunt
        self.goal = goal
        self.search_fn = search_fn
        self.hunt_rounds = hunt_rounds
        self.hunt_stats: Dict[str, Any] = {}

    def log(self, msg: str) -> None:
        self._log(msg)
        if self.run_id is not None:
            try:
                self.store.append_log(self.run_id, f"{time.strftime('%H:%M:%S')} {msg}")
            except Exception:
                pass

    def _collect_keys(self) -> None:
        s = self.policy.settings
        need = []
        if (s.discovery or s.discovery_onion) and s.search_provider == "brave":
            need.append("brave")
        if s.breach_lookup and s.breach_provider == "hibp":
            need.append("hibp")
        for k in need:
            label, where, env = KEY_INFO[k]
            if os.environ.get(env):
                self._keys[k] = os.environ[env]
                continue
            if not self.ask:
                self.log(f"[!] {label} needed: set {env} or run interactively")
                continue
            ans = self.ask({"type": "api_key", "service": k, "label": label, "where": where, "env": env}) or {}
            if ans.get("value"):
                self._keys[k] = ans["value"].strip()
                self.log(f"[+] {label} received for this run (not saved)")
            else:
                self.log(f"[-] no {label}; that source is skipped")

    def run(self) -> int:
        p, s = self.policy, self.policy.settings
        profile = profile_name(p)
        self.run_id = self.store.start_run(profile, p.owner)
        if self.on_start:
            self.on_start(self.run_id)
        status = "done"
        findings: List[Dict[str, Any]] = []
        stats: Dict[str, Any] = {"pages": 0, "pages_failed": 0, "pages_with_hits": 0, "errors": {},
                                 "ocr_pages": 0, "logged_in": [], "login_walls": []}
        kb = attack.load(auto_update=self.update_attack, log=self.log)
        self.log(f"[+] knowledge base: {kb.describe()}")
        lm: Optional[LoginManager] = None
        try:
            self._collect_keys()
            fetcher = Fetcher(s, log=self.log)
            if self.fetcher_hook:
                self.fetcher_hook(fetcher)
            detector = Detector(p)
            brain = None
            if s.brain != "off":
                from .brain import Brain
                brain = Brain.get(log=self.log, allow_download=True)
                if brain:
                    self.log("[+] built-in AI: on (all-MiniLM-L6-v2, runs locally)")
                elif s.brain == "on":
                    self.log("[!] built-in AI was requested but could not be loaded")
            self.brain = brain
            assist = Assist(p, brain) if brain else None
            lm = LoginManager(fetcher, self.ask if s.login_prompt else None, log=self.log,
                              timeout=s.login_timeout, browser_done=self.browser_done)
            for lg in p.logins:
                lm.login((urlparse(lg["url"]).hostname or "").lower(), lg["url"], lg["method"])
            seeds = [(u, s.depth) for u in p.sites + self.extra_urls]
            if (s.discovery or s.discovery_onion) and not self.hunt:
                found = discover(p, fetcher.clear, log=self.log, keys=self._keys, search_fn=self.search_fn)
                seeds += [(u, 0) for u in found["surface"]]
                seeds += [(u, 1) for u in found["onion"]]
                stats["discovered"] = {k: len(v) for k, v in found.items()}
            if s.breach_lookup:
                stats["breaches"] = breach_lookup(p, fetcher.clear, log=self.log, keys=self._keys)
            if not seeds and not self.hunt:
                self.log("[!] nothing to scan: add 'sites' to your policy or turn on discovery")
            if any(".onion" in u for u, _ in seeds) and not s.use_tor:
                self.log("[!] some targets are .onion sites but Tor is off; they will be skipped")
            if s.ocr:
                from . import ocr
                self.log(f"[+] OCR: {ocr.available() or 'not installed (pip install rapidocr_onnxruntime)'}")
            walled: Dict[str, List[tuple]] = {}
            hot: set = set()
            depth_of = {u: d for u, d in seeds}

            def on_page(page: Page) -> None:
                stats["pages"] += 1
                if page.login_wall:
                    host = (urlparse(page.url).hostname or "").lower()
                    if not LOGIN_PATH.search(urlparse(page.url).path) or page.url in depth_of:
                        walled.setdefault(host, []).append((page.url, depth_of.get(page.url, s.depth)))
                        lm.note_wall(host, page.final_url or page.url)
                    self.log(f"[~] {page.url}  (needs a login)")
                    return
                if not page.ok:
                    stats["pages_failed"] += 1
                    key = (page.error or "error").split(":")[0][:60]
                    stats["errors"][key] = stats["errors"].get(key, 0) + 1
                    self.log(f"[-] {page.url}  ({page.error})")
                    return
                if page.ocr_chars:
                    stats["ocr_pages"] += 1
                url = page.final_url or page.url
                found_any = False
                if page.text:
                    found_any |= judge(url, page.text, page.title, page.content_type, page,
                                       ocr_note=bool(page.ocr_chars and not page.image_texts),
                                       links=page.links)
                # text read from images on the page: reported at the image's own address
                for src, itext in page.image_texts:
                    found_any |= judge(src, itext, page.title, "image/*", page, ocr_note=True,
                                       ctx_from=(url, page.text))
                if found_any:
                    hot.add(page.url)
                    if assist:
                        assist.mark(page.url)
                else:
                    self.log(f"[ ] {page.url}" + ("  (+image text)" if page.ocr_chars else ""))

            def judge(url, text, title, content_type, page, ocr_note=False, links=(), ctx_from=None) -> bool:
                ocr_text = ocr_note or content_type.startswith("image/") or bool(page.ocr_chars and not page.image_texts)
                scan, body = detector.scan_page(text, links, ocr=ocr_text)
                if assist:
                    assist.semantic_hits(text, scan)
                if not scan.hits:
                    return False
                stats["pages_with_hits"] += 1
                if ctx_from:
                    ctx = classify(ctx_from[0], ctx_from[1] + "\n" + text, "text/html")
                    ctx.url = url
                else:
                    ctx = classify(url, text, content_type)
                if assist:
                    assist.categorise(ctx, (ctx_from[1] if ctx_from else "") + "\n" + text, title)
                fs = judge_page(p, url, ctx, scan, body, kb)
                if assist:
                    assist.namesakes(fs, scan, body if not ctx_from else ctx_from[1] + "\n" + text)
                if ocr_note:
                    for f in fs:
                        f["reasons"].append("read from an image" + (f" on {ctx_from[0]}" if ctx_from else ""))
                if lm.logged_in.get(ctx.host):
                    for f in fs:
                        f["reasons"].append("seen while logged in with your own account (visible to members)")
                findings.extend(fs)
                worst = min(fs, key=lambda f: VERDICT_ORDER.index(f["verdict"]))["verdict"] if fs else "-"
                self.log(f"[!] {url}  -> {len(fs)} finding(s), worst: {worst.upper()}")
                return bool(fs)

            if self.hunt:
                from .discovery import make_search
                from .hunt import Hunter
                search = self.search_fn or make_search(p, fetcher.clear, self._keys, self.log)
                hunter = Hunter(p, search, fetcher, detector, brain=brain, assist=assist, log=self.log,
                                max_pages=s.max_pages, workers=s.workers, goal=self.goal, rounds=self.hunt_rounds)
                self.log(f"[*] hunting for: {hunter.goal_text[:160]}")
                self.hunt_stats = hunter.run(on_page, lambda pg: pg.url in hot, should_stop=self.stop_event.is_set,
                                             seeds=[u for u, _ in seeds], goal=self.goal)
                stats["hunt"] = {k: (v if not isinstance(v, list) else len(v)) for k, v in self.hunt_stats.items()}
            else:
                crawl(seeds, fetcher, s.max_pages, s.workers, on_page, should_stop=self.stop_event.is_set,
                      score=assist.link_scorer() if (assist and s.focused) else None,
                      offsite_hops=s.offsite_hops, files=bool(s.ocr))
            # second pass: sites that needed a login, if the user chose to log in
            pend = lm.pending()
            if pend and not self.stop_event.is_set() and lm.ask:
                self.log(f"[*] {len(pend)} site(s) need a login: {', '.join(pend)}")
                retry = []
                for host, url in pend.items():
                    if self.stop_event.is_set():
                        break
                    if lm.login(host, url):
                        retry += walled.get(host, [])
                if retry:
                    left = max(10, s.max_pages - stats["pages"])
                    crawl(retry, fetcher, left, s.workers, on_page, should_stop=self.stop_event.is_set)
            stats["logged_in"] = sorted(lm.logged_in)
            if assist:
                stats["ai"] = dict(assist.stats, model="all-MiniLM-L6-v2", calls=brain.calls)
            stats["login_walls"] = sorted(set(walled) - set(lm.logged_in))
            if self.stop_event.is_set():
                status = "stopped"
            if assist:
                assist.finish()
            if s.ai and findings:
                review(findings, p, LocalAI(s.ai_url, s.ai_model, log=self.log), log=self.log)
            # one finding per (attribute, url): keep the strongest if a page was read twice
            uniq: Dict[str, Dict[str, Any]] = {}
            for f in findings:
                cur = uniq.get(f["fingerprint"])
                if not cur or VERDICT_ORDER.index(f["verdict"]) < VERDICT_ORDER.index(cur["verdict"]):
                    uniq[f["fingerprint"]] = f
            findings = list(uniq.values())
            known = self.store.known_fingerprints(profile, self.run_id)
            for f in findings:
                f["is_new"] = f["fingerprint"] not in known
            mosaic = analyse(findings, kb)
            stats["verdicts"] = {v: sum(1 for f in findings if f["verdict"] == v) for v in VERDICT_ORDER}
            stats["new"] = sum(1 for f in findings if f["is_new"] and f["verdict"] != "expected")
            prev = self.store.previous_run(self.run_id, profile)
            self.store.add_findings(self.run_id, findings)
            if prev:
                stats["previous_run"] = prev
                stats["gone"] = len(self.store.gone_since(self.run_id, prev))
            self.store.finish_run(self.run_id, status, stats, mosaic, kb.describe())
            self.log(f"[✔] run #{self.run_id} {status}: {stats['pages']} pages, {len(findings)} findings "
                     f"({', '.join(f'{k} {v}' for k, v in stats['verdicts'].items() if v)}), "
                     f"mosaic risk {mosaic['score']}/100, {stats['new']} new since last run")
        except Exception as e:
            self.log(f"[x] scan failed: {e.__class__.__name__}: {e}")
            self.store.finish_run(self.run_id, "failed", stats, {}, kb.describe())
            raise
        finally:
            self._keys.clear()
            if lm is not None:
                try:   # drop borrowed sessions
                    fetcher.clear.cookies.clear()
                    if fetcher.tor is not None:
                        fetcher.tor.cookies.clear()
                except Exception:
                    pass
        return self.run_id
