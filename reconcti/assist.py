"""How a scan uses the built-in AI (reconcti.brain). Every decision it makes is written into
the finding's reasons, so the user can see what the AI changed and why."""
from __future__ import annotations

from typing import Any, Dict, List, Set

from .brain import THRESHOLDS, Brain, profile_text
from .context import Context
from .detect import Hit, PageScan
from .policy import Policy


class Assist:
    def __init__(self, policy: Policy, brain: Brain):
        self.p = policy
        self.b = brain
        self.topics = [a for a in policy.attributes if a.kind == "topic" and a.describe]
        self.profile = profile_text(policy)
        self.hot: Set[str] = set()
        self._known: List[str] = []                       # text around your name on pages that are surely you
        self._pending: List[tuple] = []                   # (finding, text around the name) to decide at the end
        self.stats: Dict[str, int] = {"meaning_hits": 0, "categorised": 0, "not_you": 0, "kept_as_you": 0}
        goal: List[str] = [policy.owner]
        for a in policy.attributes:
            if a.kind in ("name", "employer", "keyword", "username"):
                goal += a.values[:2]
            elif a.kind == "topic":
                goal += a.values[:2] + ([a.describe] if a.describe else [])
        self.goal_text = "; ".join(g for g in goal if g)
        self.goal = self.b.embed([self.goal_text])[0]

    # ---------------------------------------------------------- topics by meaning
    def semantic_hits(self, text: str, scan: PageScan) -> None:
        if not self.topics or not text.strip():
            return
        have = {h.attr_id for h in scan.hits}
        for a in self.topics:
            if a.id in have:
                continue
            score, s, e = self.b.best_passage(a.describe, text)
            if score >= THRESHOLDS["topic"]:
                scan.hits.append(Hit(a.id, "topic", a.describe, f"meaning match (built-in AI, similarity {score:.2f})",
                                     round(min(0.95, 0.45 + score), 2), s, e, text[s:e][:240]))
                self.stats["meaning_hits"] += 1

    # ---------------------------------------------------------- page type
    def categorise(self, ctx: Context, text: str, title: str = "") -> None:
        if ctx.categories != ["other"] or len(text.strip()) < 80:
            return
        cat, score = self.b.page_category(text, title)
        if cat:
            ctx.categories = [cat]
            ctx.signals.append(f"{cat}: built-in AI reading of the page (similarity {score:.2f})")
            self.stats["categorised"] += 1

    # ---------------------------------------------------------- namesakes
    # A page that shows only your name might be about someone else with the same name. The
    # AI compares the text around the name with (a) what you said about yourself and (b) the
    # text around your name on pages that are certainly you (they also show your email, phone,
    # handle...). That second part is learnt during the scan, so the decision is made at the end.
    def namesakes(self, findings: List[Dict[str, Any]], scan: PageScan, text: str) -> None:
        names = [h for h in scan.hits if h.kind == "name"]
        if not names:
            return
        h = max(names, key=lambda x: x.confidence)
        window = text[max(0, h.start - 400): h.end + 400]
        sure = any(not f.get("ambiguous") for f in findings if f["kind"] == "name")
        if sure:
            self._known.append(window)
            return
        for f in findings:
            if not f.get("ambiguous") or f["verdict"] == "compromise" or self._own_place(f):
                continue
            self._pending.append((f, window))

    def _own_place(self, f: Dict[str, Any]) -> bool:
        """Matched by a rule naming a specific site (yours, your employer's): not a namesake."""
        r = f.get("rule") or ""
        return f["verdict"] == "expected" and bool(r) and not r.startswith("category:") and r not in ("*", "onion")

    def finish(self) -> None:
        """Decide the pending name-only findings (call once, after the last page)."""
        if not self._pending:
            return
        refs = ([self.profile] if self.profile else []) + self._known[-40:]
        if not refs:
            return
        rv = self.b.embed(refs)
        pv = self.b.embed([w for _, w in self._pending])
        sims = pv @ rv.T
        for (f, _), row in zip(self._pending, sims):
            sim = float(row.max())
            if sim < THRESHOLDS["namesake"]:
                f["verdict"] = "not_you"
                f["severity"] = 0
                f["reasons"].append(f"the built-in AI judged this is probably someone else with your name: the page "
                                    f"reads unlike what you said about yourself and unlike the pages that are "
                                    f"certainly you (best similarity {sim:.2f})")
                f["actions"] = ["Nothing to do if this is not you. If it is you, mark it in the app."]
                self.stats["not_you"] += 1
            else:
                f["reasons"].append(f"the built-in AI found the page consistent with you (similarity {sim:.2f})")
                self.stats["kept_as_you"] += 1
        self._pending = []

    # ---------------------------------------------------------- focused crawling
    def mark(self, url: str) -> None:
        self.hot.add(url)

    def link_scorer(self):
        def score(link: str, anchor: str, page) -> float:
            s = self.b.link_score(self.goal, link, anchor)
            if page is not None and (page.url in self.hot or (page.final_url or "") in self.hot):
                s += 0.15
            return s
        return score
