"""The hunter: an agent-style search loop that goes looking for what you watch.

    plan       turn the policy (and an optional plain-language goal) into search queries
    search     run them on the configured search provider (DuckDuckGo, Brave or SearXNG)
    rank       score every result by meaning (built-in AI) and by whether its snippet already
               shows one of your watched values
    read       fetch the best leads, judge them exactly like a normal scan
    follow     from pages that matched, follow the links whose anchor text is closest to the goal
    expand     learn new queries from what it found (more of the same site, phrases next to hits)
    stop       when the page budget is spent or a round finds nothing new

It only reads: no posting, no logins it was not given, robots.txt and rate limits as usual.
"""
from __future__ import annotations

import heapq
import itertools
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Set
from urllib.parse import urldefrag, urlparse

from .auth import LOGIN_PATH, safe_to_follow
from .detect import Detector
from .discovery import queries as base_queries
from .fetch import Fetcher, Page, crawlable, private_host
from .policy import Policy

CAP_PHRASE = re.compile(r"\b(?:[A-Z][\w'’\-]+(?:\s+(?:of|the|and|&|de|van|der)?\s*[A-Z][\w'’\-]+){1,3})\b")


def _host(u: str) -> str:
    return (urlparse(u).hostname or "").lower()


class Hunter:
    def __init__(self, policy: Policy, search: Callable[[str], List[Dict[str, str]]], fetcher: Fetcher,
                 detector: Detector, brain=None, assist=None, log: Callable[[str], None] = print,
                 max_pages: int = 120, rounds: int = 5, per_round_queries: int = 8, workers: int = 4,
                 goal: str = "", follow_depth: int = 2):
        self.p = policy
        self.search = search
        self.f = fetcher
        self.det = detector
        self.brain = brain
        self.assist = assist
        self.log = log
        self.max_pages = max_pages
        self.rounds = rounds
        self.per_round = per_round_queries
        self.workers = workers
        self.follow_depth = follow_depth
        self.goal_text = ((assist.goal_text if assist else policy.owner) + ("; " + goal if goal else "")).strip("; ")
        self.goal_vec = brain.embed([self.goal_text])[0] if brain else None
        self.goal_words = {w.lower() for w in re.findall(r"\w{4,}", goal)}
        self.stats: Dict[str, Any] = {"queries": [], "results": 0, "fetched": 0, "relevant": 0, "rounds": 0,
                                      "followed": 0, "expansions": []}

    # ---------------------------------------------------------------- scoring
    def _meaning(self, text: str) -> float:
        if self.brain is None or not text.strip():
            words = {w.lower() for w in re.findall(r"\w{4,}", text)}
            return 0.1 * len(words & self.goal_words)
        return float(self.brain.embed([text[:400]])[0] @ self.goal_vec)

    def _lexical(self, text: str) -> float:
        if not text:
            return 0.0
        sc = self.det.scan(text)
        return min(1.0, 0.5 * len({h.attr_id for h in sc.hits}))

    def score_result(self, r: Dict[str, str]) -> float:
        blob = f"{r.get('title', '')}. {r.get('snippet', '')}"
        return self._meaning(blob) + self._lexical(blob)

    def score_link(self, link: str, anchor: str) -> float:
        if self.brain is not None:
            return self.brain.link_score(self.goal_vec, link, anchor)
        return self._meaning(anchor + " " + link)

    # ---------------------------------------------------------------- planning
    def plan(self, goal: str = "") -> List[str]:
        qs = base_queries(self.p, max_q=40)
        if goal:
            qs.insert(0, goal)
        return list(dict.fromkeys(qs))

    def expand(self, page: Page) -> List[str]:
        """New queries from a page that matched: more of that site, and phrases next to the hit."""
        out: List[str] = []
        host = _host(page.final_url or page.url)
        primary = next((a.values[0] for a in self.p.attributes if a.kind in ("name", "keyword", "username", "email")
                        and a.values), "")
        if primary and host:
            out.append(f'site:{host} "{primary}"')
        sc = self.det.scan(page.text)
        cands: List[str] = []
        for h in sc.hits[:5]:
            win = page.text[max(0, h.start - 300): h.end + 300]
            for m in CAP_PHRASE.finditer(win):
                ph = m.group(0).strip()
                if ph.lower() not in self.goal_text.lower() and 5 < len(ph) < 60:
                    cands.append(ph)
        cands = list(dict.fromkeys(cands))[:12]
        if cands and self.brain is not None:
            ranked = sorted(cands, key=lambda c: -self._meaning(c))[:2]
        else:
            ranked = cands[:1]
        for ph in ranked:
            out.append(f'"{primary}" "{ph}"' if primary else f'"{ph}"')
        return out

    # ---------------------------------------------------------------- loop
    def run(self, on_page: Callable[[Page], None], is_relevant: Callable[[Page], bool],
            should_stop: Callable[[], bool] = lambda: False, seeds: Optional[List[str]] = None,
            goal: str = "") -> Dict[str, Any]:
        tie = itertools.count()
        heap: List = []
        seen: Set[str] = set()
        asked: Set[str] = set()
        todo = self.plan(goal)

        def push(url: str, score: float, depth: int, why: str) -> None:
            u = urldefrag(url)[0]
            if u in seen or not crawlable(u, allow_images=True) or not safe_to_follow(u):
                return
            if why != "seed" and private_host(u) and _host(u) not in seed_hosts:
                return
            seen.add(u)
            heapq.heappush(heap, (-score, next(tie), u, depth, why))

        seed_hosts = {_host(s) for s in seeds or []}
        for s in seeds or []:
            push(s, 10.0, 0, "seed")
        per_round_pages = max(4, self.max_pages // max(1, self.rounds))
        pool = ThreadPoolExecutor(max_workers=max(1, self.workers))
        try:
            for rnd in range(self.rounds):
                if should_stop() or self.stats["fetched"] >= self.max_pages:
                    break
                self.stats["rounds"] = rnd + 1
                batch_q = [q for q in todo if q not in asked][: self.per_round]
                for q in batch_q:
                    asked.add(q)
                    try:
                        res = self.search(q)
                    except Exception as e:
                        self.log(f"[!] search failed for one query ({e.__class__.__name__})")
                        continue
                    self.stats["queries"].append(q)
                    self.stats["results"] += len(res)
                    for r in res:
                        push(r["url"], self.score_result(r), 0, f"search: {q}")
                found_this_round = 0
                budget = min(per_round_pages, self.max_pages - self.stats["fetched"])
                while heap and budget > 0 and not should_stop():
                    take = [heapq.heappop(heap) for _ in range(min(self.workers, len(heap), budget))]
                    pages = list(pool.map(lambda it: (it, self.f.fetch(it[2])), take))
                    for (negscore, _, url, depth, why), page in pages:
                        budget -= 1
                        self.stats["fetched"] += 1
                        on_page(page)
                        if not page.ok or not is_relevant(page):
                            continue
                        found_this_round += 1
                        self.stats["relevant"] += 1
                        for q in self.expand(page):
                            if q not in asked and q not in todo:
                                todo.append(q)
                                self.stats["expansions"].append(q)
                        if depth >= self.follow_depth:
                            continue
                        for link in page.links:
                            if LOGIN_PATH.search(urlparse(link).path or ""):
                                continue
                            sc = self.score_link(link, page.anchors.get(link, ""))
                            if _host(link) != _host(url):
                                sc -= 0.1
                            push(link, sc + 0.1, depth + 1, f"link from {url}")
                            self.stats["followed"] += 1
                self.log(f"[*] hunt round {rnd + 1}: {len(batch_q)} queries, {found_this_round} relevant page(s), "
                         f"{self.stats['fetched']}/{self.max_pages} pages read")
                if found_this_round == 0 and not [q for q in todo if q not in asked] and not heap:
                    break
        finally:
            pool.shutdown(wait=True)
        return self.stats
