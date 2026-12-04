"""Recon: look into other people or an organisation using public pages, independent of your own profile.

Typical use: you have heard that a company passed off your work as its own, and you know a few of the
people involved. You give their names, the company, and words that describe the work; reconCTI
searches and reads public pages the same careful way a scan does, and keeps an evidence record of
every page where the targets appear:

    the address and page title, when it was read (UTC), the SHA-256 of exactly what the server sent,
    which of your targets appear on it (and together with which others), the text around each one,
    what kind of site it is, and a copy of the text read from the page.

Pages that mention several of your targets together (a person AND the company AND your project's
name) are listed first; a page with one name only may be about someone else with the same name.

What Recon does not do: it does not log in, look up breach databases, visit .onion sites, post or
download anything, score anyone's "risk" or write removal letters. robots.txt and rate limits are
respected as in a normal scan. Use it only for a lawful purpose, such as gathering evidence for
a dispute, and check the law that applies to you before collecting personal data about others.
"""
from __future__ import annotations

import copy
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from .context import classify
from .crawler import crawl
from .detect import Detector
from .fetch import Fetcher, Page
from .policy import Attribute, Policy, Settings
from .store import Store

# what each kind of target is matched as
GROUPS = [  # (field, label, detector kind, id prefix)
    ("people", "person", "name", "p"),
    ("orgs", "organisation", "keyword", "o"),
    ("keywords", "keyword", "keyword", "k"),
    ("emails", "email", "email", "e"),
    ("usernames", "username", "username", "u"),
    ("phones", "phone", "phone", "t"),
]
LEGAL_SUFFIX = re.compile(r"[,.]?\s+(?:ltd\.?|limited|llc|l\.l\.c\.|inc\.?|incorporated|plc|gmbh|ag|s\.?a\.?|"
                          r"b\.?v\.?|pty\.?(?:\s+ltd\.?)?|corp\.?|corporation|co\.?|company|llp|lp|sarl|srl|oy|ab)$",
                          re.I)
SNAPSHOT_MAX = 200_000          # characters of page text kept per evidence record
LAWFUL_USE = ("Recon reads public pages only. Use it for a lawful purpose, such as collecting evidence for a "
              "dispute, and check the data-protection law that applies to you before you keep or share "
              "personal data about other people.")


def _clean(values) -> List[str]:
    out: List[str] = []
    if isinstance(values, str):
        values = [values]
    for v in values or []:
        for part in str(v).replace("\r", "\n").split("\n"):
            part = part.strip().strip(",;").strip()
            if part and part not in out:
                out.append(part[:200])
    return out


@dataclass
class Targets:
    title: str = ""
    people: List[str] = field(default_factory=list)
    orgs: List[str] = field(default_factory=list)
    keywords: List[str] = field(default_factory=list)
    emails: List[str] = field(default_factory=list)
    usernames: List[str] = field(default_factory=list)
    phones: List[str] = field(default_factory=list)
    sites: List[str] = field(default_factory=list)      # pages to start from
    goal: str = ""                                      # what you are looking for, in a sentence

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Targets":
        t = cls(title=str(d.get("title") or "").strip()[:200], goal=str(d.get("goal") or "").strip()[:500])
        for f, *_ in GROUPS:
            setattr(t, f, _clean(d.get(f)))
        t.sites = [u for u in _clean(d.get("sites")) if u.startswith(("http://", "https://"))
                   and not (urlparse(u).hostname or "").endswith(".onion")]
        return t

    def to_dict(self) -> Dict[str, Any]:
        return {"title": self.title, "goal": self.goal, "sites": self.sites,
                **{f: getattr(self, f) for f, *_ in GROUPS}}

    def is_empty(self) -> bool:
        return not any(getattr(self, f) for f, *_ in GROUPS)

    def name(self) -> str:
        if self.title:
            return self.title
        first = [getattr(self, f)[0] for f in ("orgs", "people", "keywords", "emails", "usernames", "phones")
                 if getattr(self, f)]
        return " / ".join(first[:3]) or "untitled case"


def org_forms(org: str) -> List[str]:
    """'Acme Labs Ltd' -> ['Acme Labs Ltd', 'Acme Labs'] so 'Acme Labs Limited' and 'Acme Labs' also match."""
    forms = [org]
    stem = LEGAL_SUFFIX.sub("", org).strip(" ,.")
    if stem and stem.lower() != org.lower() and len(stem) >= 4:
        forms.append(stem)
    return forms


def build_policy(t: Targets, settings: Optional[Settings] = None) -> Policy:
    """A throwaway policy whose 'identity' is the targets. Each value gets its own id, so the evidence
    says exactly which target was found."""
    attrs: List[Attribute] = []
    for f, _label, kind, prefix in GROUPS:
        for i, v in enumerate(getattr(t, f), 1):
            values = org_forms(v) if f == "orgs" else [v]
            attrs.append(Attribute(id=f"{prefix}{i}", kind=kind, values=values, expected=["*"], forbidden=[]))
    s = copy.deepcopy(settings) if settings else Settings()
    # Recon is public-pages only, whatever the saved settings say
    s.respect_robots = True
    s.use_tor = False
    s.discovery_onion = False
    s.breach_lookup = False
    s.login_prompt = False
    s.ai = False
    s.user_agent = s.user_agent or Settings().user_agent
    return Policy(owner=t.name(), attributes=attrs, sites=list(t.sites), settings=s, about=t.goal)


def target_labels(t: Targets) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for f, label, _kind, prefix in GROUPS:
        for i, v in enumerate(getattr(t, f), 1):
            out[f"{prefix}{i}"] = {"label": label, "value": v}
    return out


def queries(t: Targets, max_q: int = 40) -> List[str]:
    """Search queries, strongest first: people together with the organisation, then each target alone."""
    q: List[str] = []
    orgs = [org_forms(o)[-1] for o in t.orgs]
    for p in t.people:
        for o in orgs[:3]:
            q.append(f'"{p}" "{o}"')
    for k in t.keywords:
        for o in orgs[:2]:
            q.append(f'"{o}" "{k}"')
        for p in t.people[:2]:
            q.append(f'"{p}" "{k}"')
    q += [f'"{f}"' for o in t.orgs for f in org_forms(o)]
    q += [f'"{p}"' for p in t.people]
    q += [f'"{k}"' for k in t.keywords]
    q += [f'"{v}"' for v in t.emails + t.usernames + t.phones]
    return list(dict.fromkeys(q))[:max_q]


_SECRET = re.compile(r"((?:pass(?:word|wd)?|pwd)\s*[:=]\s*)\S{3,}", re.I)


def excerpt(text: str, start: int, end: int, width: int = 180) -> str:
    s, e = max(0, start - width), min(len(text), end + width)
    chunk = _SECRET.sub(r"\1******", text[s:e])
    chunk = re.sub(r"\s+", " ", chunk).strip()
    return ("…" if s > 0 else "") + chunk + ("…" if e < len(text) else "")


def iso(ts: Optional[float]) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts)) if ts else "-"


class Investigation:
    def __init__(self, targets: Targets, settings: Optional[Settings] = None, store: Optional[Store] = None,
                 log: Callable[[str], None] = print, search: bool = True,
                 search_fn: Optional[Callable] = None, on_start: Optional[Callable[[int], None]] = None,
                 fetcher_hook: Optional[Callable[[Fetcher], None]] = None, rounds: int = 5):
        self.t = targets
        self.policy = build_policy(targets, settings)
        self.store = store or Store()
        self._log = log
        self.use_search = search
        self.search_fn = search_fn
        self.on_start = on_start
        self.fetcher_hook = fetcher_hook
        self.rounds = rounds
        self.stop_event = threading.Event()
        self.case_id: Optional[int] = None

    def log(self, msg: str) -> None:
        self._log(msg)
        if self.case_id is not None:
            try:
                self.store.append_case_log(self.case_id, f"{time.strftime('%H:%M:%S')} {msg}")
            except Exception:
                pass

    def run(self) -> int:
        t, p, s = self.t, self.policy, self.policy.settings
        if t.is_empty():
            raise ValueError("give at least one person, organisation, keyword, email, username or phone number")
        self.case_id = self.store.start_case(t.name(), t.to_dict())
        if self.on_start:
            self.on_start(self.case_id)
        labels = target_labels(t)
        stats: Dict[str, Any] = {"pages": 0, "pages_failed": 0, "evidence": 0, "skipped_login": 0,
                                 "targets_found": {}, "errors": {}}
        status = "done"
        lock = threading.Lock()
        try:
            self.log("[i] " + LAWFUL_USE)
            fetcher = Fetcher(s, log=self.log)
            if self.fetcher_hook:
                self.fetcher_hook(fetcher)
            detector = Detector(p)
            brain = None
            if s.brain != "off":
                from .brain import Brain
                brain = Brain.get(log=self.log, allow_download=True)
                if brain:
                    self.log("[+] built-in AI: on (ranks pages and links by meaning; runs locally)")
            goal_text = "; ".join([t.goal] + t.orgs[:2] + t.people[:3] + t.keywords[:3]).strip("; ")
            hot: set = set()

            def on_page(page: Page) -> None:
                with lock:
                    stats["pages"] += 1
                if page.login_wall:
                    with lock:
                        stats["skipped_login"] += 1
                    self.log(f"[~] {page.url}  (needs a login: skipped, Recon reads public pages only)")
                    return
                if not page.ok:
                    key = (page.error or "error").split(":")[0][:60]
                    with lock:
                        stats["pages_failed"] += 1
                        stats["errors"][key] = stats["errors"].get(key, 0) + 1
                    self.log(f"[-] {page.url}  ({page.error})")
                    return
                url = page.final_url or page.url
                got = False
                if page.text:
                    got |= record(url, page.text, page, page.links, ocr=bool(page.ocr_chars and not page.image_texts))
                for src, itext in page.image_texts:
                    got |= record(src, itext, page, (), ocr=True, on=url)
                if got:
                    hot.add(page.url)
                else:
                    self.log(f"[ ] {page.url}")

            def record(url: str, text: str, page: Page, links, ocr: bool = False, on: str = "") -> bool:
                scan, body = detector.scan_page(text, links, ocr=ocr)
                if not scan.hits:
                    return False
                matched: Dict[str, Dict[str, Any]] = {}
                for h in scan.hits:
                    m = matched.setdefault(h.attr_id, {"target": h.attr_id, **labels.get(h.attr_id, {}),
                                                       "text": h.text, "count": 0, "excerpts": [],
                                                       "confidence": h.confidence})
                    m["count"] += 1
                    m["confidence"] = max(m["confidence"], h.confidence)
                    if len(m["excerpts"]) < 2 and h.end <= len(body):
                        ex = excerpt(body, h.start, h.end)
                        if ex not in m["excerpts"]:
                            m["excerpts"].append(ex)
                ctx = classify(on or url, text, page.content_type if not on else "text/html")
                rel = None
                if brain is not None and goal_text and text.strip():
                    try:
                        rel = round(brain.best_passage(goal_text, text)[0], 3)
                    except Exception:
                        rel = None
                ev = {"url": url, "host": (urlparse(url).hostname or "").lower(), "title": page.title or "",
                      "category": ctx.primary, "fetched": page.fetched_at or time.time(), "sha256": page.sha256,
                      "last_modified": page.last_modified, "status": page.status,
                      "content_type": "image (text read by OCR)" if on else page.content_type,
                      "matched": sorted(matched.values(), key=lambda m: m["target"]),
                      "n_targets": len(matched), "relevance": rel,
                      "source": f"image on {on}" if on else ("read by OCR" if ocr else ""),
                      "snapshot": text[:SNAPSHOT_MAX]}
                self.store.add_evidence(self.case_id, ev)
                with lock:
                    stats["evidence"] += 1
                    for aid in matched:
                        stats["targets_found"][aid] = stats["targets_found"].get(aid, 0) + 1
                names = ", ".join(labels.get(a, {}).get("value", a) for a in sorted(matched))
                self.log(f"[!] {url}  -> {len(matched)} target(s): {names}")
                return True

            seeds = [(u, s.depth) for u in t.sites]
            if self.use_search:
                from .discovery import make_search
                from .hunt import Hunter
                import os
                keys = {"brave": os.environ["BRAVE_API_KEY"]} if os.environ.get("BRAVE_API_KEY") else {}
                search = self.search_fn or make_search(p, fetcher.clear, keys, self.log)
                hunter = Hunter(p, search, fetcher, detector, brain=brain, log=self.log, max_pages=s.max_pages,
                                workers=s.workers, goal=t.goal, rounds=self.rounds)
                hunter.goal_text = goal_text or hunter.goal_text
                hunter.goal_words = {w.lower() for w in re.findall(r"\w{4,}", hunter.goal_text)}
                if brain is not None:
                    hunter.goal_vec = brain.embed([hunter.goal_text])[0]
                hunter.plan = lambda goal="": list(dict.fromkeys(([goal] if goal else []) + queries(t)))
                self.log(f"[*] searching for: {hunter.goal_text[:160]}")
                hs = hunter.run(on_page, lambda pg: pg.url in hot, should_stop=self.stop_event.is_set,
                                seeds=[u for u, _ in seeds], goal=t.goal)
                stats["search"] = {k: (v if not isinstance(v, list) else len(v)) for k, v in hs.items()}
                stats["queries"] = list(hs.get("queries") or [])
            else:
                if not seeds:
                    self.log("[!] nothing to read: give start pages, or turn on web search")
                crawl(seeds, fetcher, s.max_pages, s.workers, on_page, should_stop=self.stop_event.is_set,
                      offsite_hops=s.offsite_hops, files=bool(s.ocr))
            if self.stop_event.is_set():
                status = "stopped"
            stats["targets_missing"] = [labels[a]["value"] for a in labels if a not in stats["targets_found"]]
            self.store.finish_case(self.case_id, status, stats)
            self.log(f"[✔] case #{self.case_id} {status}: {stats['pages']} pages read, "
                     f"{stats['evidence']} with evidence")
        except Exception as e:
            self.log(f"[x] recon failed: {e.__class__.__name__}: {e}")
            self.store.finish_case(self.case_id, "failed", stats)
            raise
        return self.case_id


def bundle(store: Store, case_id: int, snapshots: bool = False) -> Dict[str, Any]:
    case = store.case(case_id)
    if not case:
        raise KeyError(f"case {case_id} not found")
    ev = store.evidence(case_id, with_snapshots=snapshots)
    for e in ev:   # the text around the targets, without repeats (several targets often share one passage)
        e["excerpts"] = list(dict.fromkeys(x for m in e["matched"] for x in (m.get("excerpts") or [])[:1]))[:3]
    by_site: Dict[str, List[Dict[str, Any]]] = {}
    for e in ev:
        by_site.setdefault(e["host"], []).append(e)
    sites = sorted(by_site.items(), key=lambda kv: (-max(e["n_targets"] for e in kv[1]), -len(kv[1]), kv[0]))
    return {"case": case, "evidence": ev, "sites": sites, "labels": target_labels(Targets.from_dict(case["targets"])),
            "lawful_use": LAWFUL_USE}


def evidence_zip(store: Store, case_id: int, pdf_bytes: Optional[bytes] = None) -> bytes:
    """case.json, one text file per page read, SHA256SUMS of those files, and the PDF report if given."""
    import hashlib
    import io
    import json
    import zipfile
    b = bundle(store, case_id, snapshots=True)
    buf = io.BytesIO()
    sums = []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        meta = {"case": dict(b["case"]), "evidence": []}
        meta["case"].pop("log", None)
        for i, e in enumerate(b["evidence"], 1):
            name = f"pages/{i:04d}-{re.sub(r'[^a-z0-9.-]', '_', (e['host'] or 'page')[:60])}.txt"
            head = (f"URL: {e['url']}\nTitle: {e['title']}\nRead at: {iso(e['fetched'])}\n"
                    f"Server Last-Modified: {e['last_modified'] or '-'}\n"
                    f"SHA-256 of the server's response: {e['sha256'] or '-'}\n"
                    f"Targets on this page: {', '.join(m.get('value', m['target']) for m in e['matched'])}\n"
                    + "-" * 72 + "\n")
            data = (head + (e.get("snapshot") or "")).encode("utf-8")
            z.writestr(name, data)
            sums.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
            rec = {k: v for k, v in e.items() if k != "snapshot"}
            rec["fetched_utc"] = iso(e["fetched"])
            rec["file"] = name
            meta["evidence"].append(rec)
        z.writestr("case.json", json.dumps(meta, indent=2, default=str))
        if pdf_bytes:
            z.writestr("report.pdf", pdf_bytes)
        z.writestr("SHA256SUMS", "\n".join(sums) + "\n")
        z.writestr("README.txt", "reconCTI Recon evidence pack\n\n"
                   "pages/      the text read from each page, with its address, time read (UTC) and the SHA-256\n"
                   "            of the server's original response\n"
                   "case.json   targets, settings, and one record per page\n"
                   "SHA256SUMS  checksums of the files in pages/ (sha256sum -c SHA256SUMS)\n"
                   "report.pdf  the printable report\n\n" + LAWFUL_USE + "\n")
    return buf.getvalue()
