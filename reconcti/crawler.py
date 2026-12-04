"""Concurrent crawler. Stays on each seed's host, respects depth and page budgets.

`offsite_hops` (default 1) lets it step off a seed's host that many times: a link from your
seed site (or a search-results / directory page you gave as a seed) to another site is
followed, and that site is then crawled within the remaining depth, but links from there to
yet another site are not (with the default of 1). This finds the pages your seeds point at
without wandering across the web.

Breadth-first by default. With a `score` function it becomes a focused (best-first)
crawler: the most promising links, judged by the built-in AI from their anchor text
and the page they sit on, are fetched first, so a small page budget finds more."""
from __future__ import annotations

import heapq
import itertools
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Iterable, List, Optional, Set, Tuple
from urllib.parse import urldefrag, urlparse

from .auth import LOGIN_PATH, safe_to_follow
from .fetch import Fetcher, Page, crawlable, private_host


def _host(u: str) -> str:
    return (urlparse(u).hostname or "").lower()


Score = Callable[[str, str, Page], float]   # (link, anchor text, page it was found on) -> priority


def crawl(seeds: Iterable[Tuple[str, int]], fetcher: Fetcher, max_pages: int, workers: int,
          on_page: Callable[[Page], None], should_stop: Callable[[], bool] = lambda: False,
          score: Optional[Score] = None, same_host: bool = True, offsite_hops: int = 1,
          files: bool = False) -> int:
    """Crawl from (url, depth_budget) seeds. A seed with budget 0 is fetched but not expanded.

    Returns the number of pages fetched."""
    hops_cap = offsite_hops if same_host else 10 ** 6
    if score is not None:
        return _focused(seeds, fetcher, max_pages, workers, on_page, should_stop, score, hops_cap, files)
    seen: Set[str] = set()
    frontier: List[Tuple[str, int, str, int]] = []
    for url, budget in seeds:
        u = urldefrag(url.strip())[0]
        if u and u not in seen and crawlable(u, allow_images=True):
            seen.add(u)
            frontier.append((u, budget, _host(u), 0))
    fetched = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        while frontier and fetched < max_pages and not should_stop():
            batch = frontier[: max_pages - fetched]
            frontier = frontier[len(batch):]
            results = list(pool.map(lambda item: (item, fetcher.fetch(item[0])), batch))
            nxt: List[Tuple[str, int, str, int]] = []
            for (url, budget, scope, hops), page in results:
                fetched += 1
                on_page(page)
                if not page.ok or budget <= 0:
                    continue
                for link in page.links:
                    link = urldefrag(link)[0]
                    step = _step(link, scope, hops, hops_cap, seen, files)
                    if step is None:
                        continue
                    seen.add(link)
                    nxt.append((link, budget - 1) + step)
            frontier = nxt + frontier
    return fetched


def _step(link: str, scope: str, hops: int, hops_cap: int, seen: Set[str], files: bool = False) -> Optional[Tuple[str, int]]:
    """(new scope, new hop count) if the link may be followed, else None."""
    if link in seen or not crawlable(link, allow_images=files) or not safe_to_follow(link) or LOGIN_PATH.search(urlparse(link).path):
        return None
    h = _host(link)
    if h == scope:
        return scope, hops
    if hops >= hops_cap or private_host(link):
        return None
    return h, hops + 1


def _focused(seeds, fetcher: Fetcher, max_pages: int, workers: int, on_page, should_stop, score: Score,
             hops_cap: int, files: bool = False) -> int:
    seen: Set[str] = set()
    tie = itertools.count()
    heap: List[Tuple[float, int, str, int, str]] = []
    for url, budget in seeds:
        u = urldefrag(url.strip())[0]
        if u and u not in seen and crawlable(u, allow_images=True):
            seen.add(u)
            heapq.heappush(heap, (-1e9, next(tie), u, budget, _host(u), 0))   # seeds first
    fetched = 0
    batch_size = max(1, workers)
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        while heap and fetched < max_pages and not should_stop():
            batch = [heapq.heappop(heap) for _ in range(min(batch_size, len(heap), max_pages - fetched))]
            results = list(pool.map(lambda item: (item, fetcher.fetch(item[2])), batch))
            for (_, _, url, budget, scope, hops), page in results:
                fetched += 1
                on_page(page)
                if not page.ok or budget <= 0:
                    continue
                for link in page.links:
                    link = urldefrag(link)[0]
                    step = _step(link, scope, hops, hops_cap, seen, files)
                    if step is None:
                        continue
                    seen.add(link)
                    try:
                        pr = float(score(link, page.anchors.get(link, ""), page))
                    except Exception:
                        pr = 0.0
                    heapq.heappush(heap, (-pr, next(tie), link, budget - 1) + step)
    return fetched
