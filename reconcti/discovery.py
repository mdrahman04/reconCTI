"""Find candidate pages instead of relying only on sites the user lists.

* Surface web: DuckDuckGo's HTML endpoint (no API key), with targeted queries
  ("exact value", value + site:pastebin.com, ...).
* Onion index: Ahmia (clear-web search over onion services). Results are only
  visited when Tor is enabled.
* Breach lookup (opt-in): XposedOrNot's free email check. This sends the email
  address to a third party, so it is off by default.

All of these are passive: they read public search results and nothing is posted
to the target sites.
"""
from __future__ import annotations

import re
from typing import Dict, List, Set
from urllib.parse import parse_qs, quote, unquote, urlparse

import requests
from bs4 import BeautifulSoup

from .policy import Policy

DDG = "https://html.duckduckgo.com/html/"
BRAVE = "https://api.search.brave.com/res/v1/web/search"
HIBP = "https://haveibeenpwned.com/api/v3/breachedaccount/"
AHMIA = "https://ahmia.fi/search/"
XON = "https://api.xposedornot.com/v1/check-email/"

LEAK_SITES = ["pastebin.com", "rentry.co", "justpaste.it", "controlc.com", "gist.github.com", "github.com",
              "docs.google.com", "scribd.com"]
SEARCHABLE = ("name", "email", "phone", "username", "address", "national_id", "passport")


def queries(policy: Policy, max_q: int = 24) -> List[str]:
    out: List[str] = []
    for a in policy.attributes:
        if a.kind not in SEARCHABLE:
            continue
        for v in a.values[:2]:
            out.append(f'"{v}"')
            if a.kind in ("email", "username", "phone"):
                out.append(f'"{v}" ({" OR ".join("site:" + s for s in LEAK_SITES[:4])})')
    for a in policy.attributes:
        if a.kind == "keyword":
            out += [f'"{v}"' for v in a.values[:2]]
        elif a.kind == "topic":
            sig = " OR ".join(a.near[:4]) if a.near else ""
            out += [f'"{v}" ({sig})' if sig else f'"{v}"' for v in a.values[:2]]
        elif a.kind == "pattern":
            out += [f'"{v.split(":", 1)[1]}"' for v in a.values if v.startswith("lookalike:")][:1]
    names = [v for a in policy.attributes if a.kind == "name" for v in a.values[:1]]
    emps = [v for a in policy.attributes if a.kind == "employer" for v in a.values[:1]]
    if names and emps:
        out.append(f'"{names[0]}" "{emps[0]}"')
    return list(dict.fromkeys(out))[:max_q]


def ddg_results(session: requests.Session, q: str, limit: int = 10) -> List[Dict[str, str]]:
    r = session.post(DDG, data={"q": q}, timeout=20)
    r.raise_for_status()
    soup = BeautifulSoup(r.text, "lxml")
    out: List[Dict[str, str]] = []
    for res in soup.select("div.result, div.web-result"):
        a = res.select_one("a.result__a")
        if not a:
            continue
        href = a.get("href") or ""
        if "uddg=" in href:
            href = unquote(parse_qs(urlparse(href).query).get("uddg", [""])[0])
        if href.startswith("http") and "duckduckgo.com" not in href:
            sn = res.select_one(".result__snippet")
            out.append({"url": href, "title": a.get_text(" ", strip=True),
                        "snippet": sn.get_text(" ", strip=True) if sn else ""})
    return _dedupe(out)[:limit]


def brave_results(session: requests.Session, q: str, key: str, limit: int = 20) -> List[Dict[str, str]]:
    r = session.get(BRAVE, params={"q": q, "count": min(limit, 20)}, timeout=20,
                    headers={"X-Subscription-Token": key, "Accept": "application/json"})
    r.raise_for_status()
    return _dedupe([{"url": x["url"], "title": x.get("title", ""), "snippet": x.get("description", "")}
                    for x in (r.json().get("web") or {}).get("results", []) if x.get("url")])[:limit]


def searxng_results(session: requests.Session, q: str, base: str, limit: int = 20) -> List[Dict[str, str]]:
    r = session.get(base.rstrip("/") + "/search", params={"q": q, "format": "json"}, timeout=20)
    r.raise_for_status()
    return _dedupe([{"url": x["url"], "title": x.get("title", ""), "snippet": x.get("content", "")}
                    for x in r.json().get("results", []) if x.get("url")])[:limit]


def _dedupe(rs: List[Dict[str, str]]) -> List[Dict[str, str]]:
    seen, out = set(), []
    for r in rs:
        if r["url"] not in seen:
            seen.add(r["url"])
            out.append(r)
    return out


def ddg_search(session: requests.Session, q: str, limit: int = 10) -> List[str]:
    return [r["url"] for r in ddg_results(session, q, limit)]


def brave_search(session: requests.Session, q: str, key: str, limit: int = 20) -> List[str]:
    return [r["url"] for r in brave_results(session, q, key, limit)]


def searxng_search(session: requests.Session, q: str, base: str, limit: int = 20) -> List[str]:
    return [r["url"] for r in searxng_results(session, q, base, limit)]


def make_search(policy: Policy, session: requests.Session, keys: Dict[str, str] = None, log=print):
    """A function q -> [{url, title, snippet}] for the configured provider (falls back to DuckDuckGo)."""
    s = policy.settings
    keys = keys or {}
    provider = s.search_provider
    if provider == "brave" and not keys.get("brave"):
        log("[!] Brave Search was chosen but no API key was given; falling back to DuckDuckGo")
        provider = "duckduckgo"
    if provider == "searxng" and not s.searxng_url:
        log("[!] settings.searxng_url is empty; falling back to DuckDuckGo")
        provider = "duckduckgo"

    def search(q: str) -> List[Dict[str, str]]:
        if provider == "brave":
            return brave_results(session, q, keys["brave"])
        if provider == "searxng":
            return searxng_results(session, q, s.searxng_url)
        return ddg_results(session, q)
    search.provider = provider  # type: ignore[attr-defined]
    return search


ONION = re.compile(r"https?://[a-z2-7]{56}\.onion[^\s\"'<>]*", re.I)


def ahmia_search(session: requests.Session, q: str, limit: int = 15) -> List[str]:
    r = session.get(AHMIA, params={"q": q}, timeout=25)
    r.raise_for_status()
    found = []
    soup = BeautifulSoup(r.text, "lxml")
    for a in soup.find_all("a", href=True):
        h = a["href"]
        if "redirect_url=" in h:
            h = unquote(parse_qs(urlparse(h).query).get("redirect_url", [""])[0])
        found.extend(ONION.findall(h))
    found.extend(ONION.findall(r.text))
    return list(dict.fromkeys(u.rstrip("/.") for u in found))[:limit]


def discover(policy: Policy, session: requests.Session, log=print,
             keys: Dict[str, str] = None, search_fn=None) -> Dict[str, List[str]]:
    s = policy.settings
    keys = keys or {}
    out: Dict[str, List[str]] = {"surface": [], "onion": []}
    seen: Set[str] = set()
    _search = search_fn or make_search(policy, session, keys, log)
    provider = getattr(_search, "provider", "custom")

    def search(q: str) -> List[str]:
        return [r["url"] for r in _search(q)]

    if s.discovery:
        for q in queries(policy):
            try:
                for u in search(q):
                    if u not in seen:
                        seen.add(u)
                        out["surface"].append(u)
            except Exception as e:
                log(f"[!] web search failed for one query ({e.__class__.__name__}); skipping")
                break
        log(f"[+] discovery ({provider}): {len(out['surface'])} candidate surface pages")
    if s.discovery_onion:
        for q in [q for q in queries(policy, 8) if " site:" not in q and "OR site:" not in q]:
            try:
                for u in ahmia_search(session, q.strip('"')):
                    if u not in seen:
                        seen.add(u)
                        out["onion"].append(u)
            except requests.RequestException as e:
                log(f"[!] Ahmia search failed ({e.__class__.__name__}); skipping onion discovery")
                break
        log(f"[+] discovery: {len(out['onion'])} candidate onion pages"
            + ("" if s.use_tor else " (Tor is off, so they will be listed but not visited)"))
    return out


def breach_lookup(policy: Policy, session: requests.Session, log=print,
                  keys: Dict[str, str] = None) -> List[Dict]:
    """Opt-in: ask XposedOrNot (free) or Have I Been Pwned (API key) about each watched email."""
    keys = keys or {}
    if policy.settings.breach_provider == "hibp":
        if not keys.get("hibp"):
            log("[!] HIBP was chosen but no API key was given; skipping breach lookup")
            return []
        return _hibp(policy, session, keys["hibp"], log)
    results = []
    for a in policy.attributes:
        if a.kind != "email":
            continue
        for v in a.values:
            try:
                r = session.get(XON + quote(v), timeout=20)
                if r.status_code == 404:
                    results.append({"attr_id": a.id, "email": v, "breaches": []})
                    continue
                r.raise_for_status()
                data = r.json()
                names = data.get("breaches") or []
                if names and isinstance(names[0], list):
                    names = names[0]
                results.append({"attr_id": a.id, "email": v, "breaches": [str(n) for n in names]})
            except (requests.RequestException, ValueError) as e:
                log(f"[!] breach lookup failed for {a.id} ({e.__class__.__name__})")
    return results


def _hibp(policy: Policy, session: requests.Session, key: str, log=print) -> List[Dict]:
    import time as _t
    results = []
    for a in policy.attributes:
        if a.kind != "email":
            continue
        for v in a.values:
            try:
                r = session.get(HIBP + quote(v), params={"truncateResponse": "true"}, timeout=20,
                                headers={"hibp-api-key": key, "user-agent": "reconCTI/2.1"})
                if r.status_code == 404:
                    results.append({"attr_id": a.id, "email": v, "breaches": []})
                elif r.status_code == 401:
                    log("[!] HIBP rejected the API key")
                    return results
                else:
                    r.raise_for_status()
                    results.append({"attr_id": a.id, "email": v, "breaches": [b.get("Name") for b in r.json()]})
            except (requests.RequestException, ValueError) as e:
                log(f"[!] HIBP lookup failed for {a.id} ({e.__class__.__name__})")
            _t.sleep(6.5)   # stay under the lowest HIBP rate limit
    return results
