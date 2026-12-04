"""Work out what kind of place a page is (source category) and what kind of page it is (genre).

Categories come from a small built-in domain list plus URL/text heuristics.
Users can extend the list with ~/.reconcti/categories.yaml:

    paste: [mypaste.example]
    academic: [myuni.ac.uk]
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse

import yaml

from .detect import EMAIL, HASH

CATEGORIES = ["paste", "breach", "data_broker", "forum", "social", "code", "academic",
              "news", "search", "onion", "cloud_doc", "gov", "personal_site", "other"]

DOMAINS: Dict[str, List[str]] = {
    "paste": ["pastebin.com", "paste.ee", "ghostbin.com", "hastebin.com", "dpaste.com", "dpaste.org",
              "rentry.co", "rentry.org", "justpaste.it", "controlc.com", "privatebin.net", "pastebin.pl",
              "paste.centos.org", "ideone.com", "0bin.net", "paste2.org", "pastelink.net", "throwbin.io",
              "katb.in", "termbin.com", "sprunge.us", "ix.io"],
    "code": ["github.com", "gist.github.com", "gitlab.com", "bitbucket.org", "raw.githubusercontent.com",
             "codeberg.org", "sourceforge.net", "huggingface.co", "kaggle.com", "replit.com", "codepen.io",
             "jsfiddle.net", "npmjs.com", "pypi.org", "stackoverflow.com"],
    "social": ["facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com", "tiktok.com",
               "reddit.com", "threads.net", "bsky.app", "mastodon.social", "youtube.com", "pinterest.com",
               "tumblr.com", "medium.com", "substack.com", "quora.com", "telegram.me", "t.me", "vk.com",
               "discord.com", "snapchat.com", "flickr.com", "about.me", "linktr.ee"],
    "data_broker": ["spokeo.com", "whitepages.com", "beenverified.com", "truepeoplesearch.com",
                    "fastpeoplesearch.com", "peoplefinders.com", "intelius.com", "radaris.com",
                    "mylife.com", "thatsthem.com", "192.com", "ukphonebook.com", "pipl.com",
                    "instantcheckmate.com", "truthfinder.com", "zabasearch.com", "peekyou.com",
                    "familytreenow.com", "clustrmaps.com", "nuwber.com", "usphonebook.com",
                    "rocketreach.co", "zoominfo.com", "apollo.io", "lusha.com", "contactout.com",
                    "signalhire.com", "hunter.io", "datanyze.com"],
    "breach": ["breachforums.st", "breachforums.is", "raidforums.com", "leakbase.io", "leak-lookup.com",
               "snusbase.com", "dehashed.com", "intelx.io", "weleakinfo.to", "leakcheck.io",
               "cracked.io", "nulled.to", "xss.is", "exploit.in"],
    "academic": ["scholar.google.com", "researchgate.net", "orcid.org", "academia.edu", "arxiv.org",
                 "ieeexplore.ieee.org", "dl.acm.org", "semanticscholar.org", "dblp.org", "springer.com",
                 "sciencedirect.com", "mdpi.com", "acm.org", "ieee.org", "nature.com", "ssrn.com"],
    "news": ["bbc.co.uk", "bbc.com", "theguardian.com", "nytimes.com", "reuters.com", "cnn.com",
             "apnews.com", "independent.co.uk", "telegraph.co.uk", "washingtonpost.com", "lemonde.fr",
             "lefigaro.fr", "spiegel.de", "zeit.de", "faz.net", "elpais.com", "elmundo.es", "corriere.it",
             "repubblica.it", "nos.nl", "abc.net.au", "smh.com.au", "cbc.ca", "theglobeandmail.com",
             "aljazeera.com", "thehindu.com", "timesofindia.indiatimes.com", "scmp.com", "japantimes.co.jp",
             "nzherald.co.nz", "irishtimes.com", "rte.ie", "dw.com", "france24.com", "euronews.com",
             "bloomberg.com", "ft.com", "wsj.com", "economist.com", "npr.org", "skynews.com", "news.sky.com",
             "dailymail.co.uk", "mirror.co.uk", "thesun.co.uk", "standard.co.uk", "metro.co.uk",
             "manchestereveningnews.co.uk", "theverge.com", "wired.com", "arstechnica.com", "techcrunch.com",
             "bleepingcomputer.com", "therecord.media", "theregister.com", "zdnet.com", "news.ycombinator.com"],
    "search": ["google.com", "bing.com", "duckduckgo.com", "ahmia.fi", "yandex.com", "search.brave.com",
               "startpage.com"],
    "cloud_doc": ["docs.google.com", "drive.google.com", "dropbox.com", "onedrive.live.com",
                  "sharepoint.com", "box.com", "notion.site", "mega.nz", "mediafire.com", "scribd.com",
                  "slideshare.net", "issuu.com", "wetransfer.com", "anonfiles.com", "gofile.io"],
    "forum": ["stackexchange.com", "4chan.org", "kiwifarms.net", "hackforums.net", "forums."],
}

TLD_CATEGORY = [
    (re.compile(r"\.onion$"), "onion"),
    (re.compile(r"\.(ac|edu)(\.[a-z]{2})?$"), "academic"),
    (re.compile(r"\.edu$"), "academic"),
    (re.compile(r"\.(gov|gouv|gob|mil)(\.[a-z]{2})?$"), "gov"),
]

PATH_HINTS = [
    (re.compile(r"/(forum|forums|thread|threads|topic|viewtopic|showthread|t/)", re.I), "forum"),
    (re.compile(r"/(paste|raw)/", re.I), "paste"),
    (re.compile(r"/(file|document|spreadsheets|presentation|drive/folders)/d/|/htmlview$|/sh/|/s/[a-z0-9]{10,}", re.I),
     "cloud_doc"),
]

# Softer wording cues for unfamiliar sites. Used only when nothing firmer (a known domain, the
# domain suffix or the URL) gave a category, and only the best-supported one (2+ distinct cues).
SOFT_HINTS = [
    ("news", re.compile(r"\b(briefing|according to|confirmed|reported|announced|breaking news|reporter|correspondent|staff writer|news desk|newsroom|editor|"
                        r"share this (?:article|story)|min(?:ute)? read|published|updated|newsletter|"
                        r"subscribe|advertisement|related stories|latest news|opinion|headlines?|"
                        r"press association|told (?:the|reporters)|said in a statement|spokesperson)\b", re.I)),
    ("code", re.compile(r"\b(repositor(?:y|ies)|commits?|pull requests?|branch(?:es)?|forks?|stars?|issues|"
                        r"readme|clone|merged?|releases?|contributors?|license|\.gitignore|npm install|"
                        r"pip install|source code)\b", re.I)),
    ("social", re.compile(r"\b(posts|followers|following|likes?|reposts?|retweets?|friends|timeline|"
                          r"follow|shared a (?:post|photo)|stories|reels|mutuals|replies)\b", re.I)),
    ("academic", re.compile(r"\b(publications|research interests|faculty|department of|professor|"
                            r"lecturer|ph\.?d|journal|conference|proceedings|citations?|h-index|"
                            r"postgraduate|undergraduate|research group|teaching|module leader)\b", re.I)),
    ("gov", re.compile(r"\b(council|ministry|government|planning application|public notice|"
                       r"official|parliament|electoral|consultation|licensing|minutes of the meeting|"
                       r"agenda item|freedom of information)\b", re.I)),
    ("paste", re.compile(r"\b(new paste|raw|expires|never expires|syntax|untitled|paste|pastes|no context needed|"
                         r"public paste|text below)\b", re.I)),
    ("cloud_doc", re.compile(r"\b(shared (?:with|by|document|folder)|view only|request access|"
                             r"open with|download|file size|last modified|anyone with the link|"
                             r"make a copy|sheet\d?)\b", re.I)),
    ("personal_site", re.compile(r"\b(my blog|about me|welcome to my|my name is|i'm a|i am a|"
                                 r"my work|my projects|get in touch|hire me|my cv|my portfolio)\b", re.I)),
]

TEXT_HINTS = [
    (re.compile(r"\b(database (leak|dump)|combo ?list|leaked (db|database)|breach(ed)? data|dumped|"
                r"fullz|stealer logs?|credentials? dump|for sale|escrow|btc|monero|xmr|fresh dump|full dump|"
                r"dump|combo|\d+(?:\.\d+)?\s?[mk]\s+(?:rows|records|lines|accounts)|sample below|full columns|"
                r"password_?hash|plaintext passwords?|cracked|vouch(?:ed)?|leaked)\b", re.I), "breach"),
    (re.compile(r"\b(people search|background (?:check|report)|public records|find anyone|reverse phone lookup|"
                r"possible (?:relatives|phones?|emails?|addresses)|current address|known addresses|"
                r"remove my info|opt[- ]out|not a consumer reporting agency|associated people|"
                r"relatives|age \d{2})\b", re.I), "data_broker"),
    (re.compile(r"\b(reply|replies|posted by|joined|reputation|thread starter|quote)\b", re.I), "forum"),
]

GENRES = ["combo_list", "dump", "profile", "mention", "document"]


@dataclass
class Context:
    url: str
    host: str
    categories: List[str] = field(default_factory=list)
    genre: str = "mention"
    signals: List[str] = field(default_factory=list)

    @property
    def primary(self) -> str:
        return self.categories[0] if self.categories else "other"


_user_domains: Optional[Dict[str, List[str]]] = None


def _load_user_domains() -> Dict[str, List[str]]:
    global _user_domains
    if _user_domains is None:
        _user_domains = {}
        p = os.path.join(os.path.expanduser(os.environ.get("RECONCTI_HOME", "~/.reconcti")), "categories.yaml")
        if os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                _user_domains = {k: [str(x).lower() for x in v] for k, v in data.items() if isinstance(v, list)}
            except (OSError, yaml.YAMLError):
                _user_domains = {}
    return _user_domains


_runtime_domains: Dict[str, List[str]] = {}


def register_domains(extra: Dict[str, List[str]]) -> None:
    """Add host -> category hints at runtime (used by the demo and by tests)."""
    for cat, doms in extra.items():
        _runtime_domains.setdefault(cat, []).extend(d.lower() for d in doms)


def _domain_in(host: str, domains: List[str]) -> bool:
    for d in domains:
        if d.endswith("."):
            if host.startswith(d) or ("." + d) in host:
                return True
        elif host == d or host.endswith("." + d):
            return True
    return False


def classify(url: str, text: str = "", content_type: str = "text/html") -> Context:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    cats: List[str] = []
    signals: List[str] = []

    def add(c: str, why: str) -> None:
        if c not in cats:
            cats.append(c)
            signals.append(f"{c}: {why}")

    for cat, doms in list(_runtime_domains.items()) + list(_load_user_domains().items()):
        if _domain_in(host, doms):
            add(cat, "your categories.yaml")
    for cat, doms in DOMAINS.items():
        if _domain_in(host, doms):
            add(cat, f"known {cat} domain")
    for rx, cat in TLD_CATEGORY:
        if rx.search(host):
            add(cat, "domain suffix")
    for rx, cat in PATH_HINTS:
        if rx.search(parsed.path or ""):
            add(cat, "URL path")
    sample = text[:20000]
    for rx, cat in TEXT_HINTS:
        n = len(rx.findall(sample))
        if (cat == "forum" and n >= 3) or (cat != "forum" and n >= 2):
            add(cat, f"page wording ({n} cues)")
    if host.endswith(".onion") and "breach" not in cats and TEXT_HINTS[0][0].search(sample):
        add("breach", "onion page with leak wording")

    if not cats:
        best, best_n = None, 0
        for cat, rx in SOFT_HINTS:
            n = len({m.group(0).lower() for m in rx.finditer(sample)})
            if n > best_n:
                best, best_n = cat, n
        if best and best_n >= 2:
            add(best, f"page wording ({best_n} different cues)")
    genre, gsig = page_genre(text, content_type, url)
    signals.extend(gsig)
    if genre in ("combo_list", "dump") and "breach" not in cats:
        add("breach", f"page looks like a {genre.replace('_', ' ')}")
    if not cats:
        cats.append("other")
    return Context(url=url, host=host, categories=cats, genre=genre, signals=signals)


COMBO_LINE = re.compile(r"^\s*[^\s:;|]+@[^\s:;|]+\.[a-z]{2,}\s*[:;|]\s*\S+", re.I | re.M)


def page_genre(text: str, content_type: str = "text/html", url: str = ""):
    sig: List[str] = []
    lines = [l for l in text.splitlines() if l.strip()]
    n = max(1, len(lines))
    combo = len(COMBO_LINE.findall(text))
    emails = len(EMAIL.findall(text))
    hashes = len(HASH.findall(text))
    if combo >= 5 and combo / n > 0.2:
        sig.append(f"genre: {combo} email:secret lines")
        return "combo_list", sig
    if emails >= 25 and emails / n > 0.3 or hashes >= 10:
        sig.append(f"genre: bulk records ({emails} emails, {hashes} hashes)")
        return "dump", sig
    if emails >= 3 and re.search(r"(?im)^\s*(?:password_?hash|passwd|pass(?:word)?|hash|pwd)\s*$", text) and \
            re.search(r"(?im)^\s*e-?mail\s*$", text):
        sig.append("genre: table of records with a password column")
        return "dump", sig
    if re.search(r"(,|;|\t)", text) and emails >= 10 and _csv_like(lines):
        sig.append("genre: delimited records")
        return "dump", sig
    if "pdf" in content_type or "officedocument" in content_type:
        return "document", sig
    if re.search(r"/(staff|people|faculty|profile|directory|team|about)(/|$)", urlparse(url).path or "", re.I) or \
            re.search(r"\b(about me|biography|bio|contact|office hours|research interests|my profile)\b", text[:5000], re.I):
        return "profile", sig
    return "mention", sig


def _csv_like(lines: List[str]) -> bool:
    if len(lines) < 10:
        return False
    counts = [l.count(",") + l.count(";") + l.count("\t") for l in lines[:200]]
    common = max(set(counts), key=counts.count)
    return common >= 2 and counts.count(common) / len(counts) > 0.6
