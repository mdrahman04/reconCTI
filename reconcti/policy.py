"""Exposure policy: the user's declaration of what to watch and where it may appear.

The policy is the core idea of reconCTI v2. Instead of treating every hit as a
"leak", each watched attribute carries the contexts where the owner EXPECTS it
to be (their staff page, their own site) and the contexts where it must NEVER
be (paste sites, breach forums, data brokers ...). Findings are then judged
against these declared norms (contextual integrity, declared by the data
subject rather than inferred from law or experts).

Context rule syntax (used in ``expected`` / ``forbidden`` lists):

    example.org              the domain and all its subdomains
    example.org/staff/*      a URL glob (scheme ignored)
    category:paste           a source category (see context.CATEGORIES)
    onion                    shorthand for category:onion
    *                        everything
"""
from __future__ import annotations

import fnmatch
import os
import stat
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import yaml

# How damaging exposure of each kind of attribute is on its own (0-100).
SENSITIVITY: Dict[str, int] = {
    "password": 100,
    "national_id": 95,
    "passport": 95,
    "card": 95,
    "bank_account": 90,
    "address": 70,
    "dob": 60,
    "phone": 55,
    "email": 40,
    "username": 25,
    "name": 15,
    "employer": 10,
    "other": 30,
    "keyword": 50,       # a project codename, a unique phrase
    "pattern": 80,       # API-key formats, your IP ranges, look-alike domains
    "topic": 60,         # your organisation near "leak", "dump", "credentials"
}
WATCH_KINDS = ("keyword", "pattern", "topic")
KINDS = sorted(SENSITIVITY)

DEFAULT_FORBIDDEN = [
    "category:paste",
    "category:breach",
    "category:data_broker",
    "category:onion",
]


@dataclass
class Attribute:
    id: str
    kind: str
    values: List[str]
    expected: List[str] = field(default_factory=list)
    forbidden: List[str] = field(default_factory=list)
    sensitivity: Optional[int] = None
    near: List[str] = field(default_factory=list)      # topic: signal words
    window: int = 25                                   # topic: max words between anchor and signal
    describe: str = ""                                 # topic: plain-language description (AI match)
    typos: bool = False                                # keyword: also match one-letter typos (noisier)
    # fuzzy matching of names (initials, reordered parts). Exact kinds ignore it.
    fuzzy: bool = True

    @property
    def weight(self) -> int:
        if self.sensitivity is not None:
            return int(self.sensitivity)
        return SENSITIVITY.get(self.kind, SENSITIVITY["other"])


@dataclass
class Settings:
    depth: int = 2
    max_pages: int = 60
    rate_per_host: float = 1.0          # seconds between requests to one host
    timeout: int = 15
    workers: int = 4
    respect_robots: bool = True
    tor_proxy: str = "socks5h://127.0.0.1:9050"
    use_tor: bool = False               # allow .onion fetching
    render_js: bool = False             # needs playwright
    discovery: bool = False             # use search engines to find new pages
    discovery_onion: bool = False       # use Ahmia (needs use_tor to follow results)
    breach_lookup: bool = False         # XposedOrNot email lookup (sends email to 3rd party)
    ai: bool = False                    # local LLM verifier via Ollama
    ai_model: str = "llama3.2:3b"
    ai_url: str = "http://127.0.0.1:11434"
    ocr: bool = False                   # read text in images / scanned PDFs (pip install rapidocr_onnxruntime)
    brain: str = "auto"                 # built-in local AI: auto (use it, download the model once) | on | off
    focused: bool = True                # with the built-in AI, follow the most promising links first
    offsite_hops: int = 1               # how many times a crawl may step from a seed's site to another site
    ocr_max_images: int = 8
    login_prompt: bool = True           # ask to log in when a page needs it
    login_timeout: int = 300            # seconds to wait for a browser login
    search_provider: str = "duckduckgo" # duckduckgo | brave | searxng
    searxng_url: str = ""
    breach_provider: str = "xposedornot"  # xposedornot | hibp
    unlisted: str = "unexpected"        # verdict when no rule matches: unexpected | expected
    user_agent: str = "reconCTI/2.1 (+passive exposure audit)"


@dataclass
class Policy:
    owner: str
    attributes: List[Attribute]
    sites: List[str] = field(default_factory=list)
    settings: Settings = field(default_factory=Settings)
    path: Optional[str] = None
    logins: List[Dict[str, str]] = field(default_factory=list)   # [{"url": login page, "method": browser|form}]
    about: str = ""        # a sentence about yourself, so the built-in AI can tell you from namesakes

    def attribute(self, attr_id: str) -> Optional[Attribute]:
        for a in self.attributes:
            if a.id == attr_id:
                return a
        return None


class PolicyError(ValueError):
    pass


def _as_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, (str, int, float)):
        return [str(v)]
    return [str(x) for x in v if str(x).strip()]


def policy_from_dict(data: Dict[str, Any], path: Optional[str] = None) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping")
    owner = str(data.get("owner") or "").strip() or "me"
    attrs: List[Attribute] = []
    seen = set()
    for i, raw in enumerate(data.get("identity") or []):
        if not isinstance(raw, dict):
            raise PolicyError(f"identity[{i}] must be a mapping")
        kind = str(raw.get("kind", "other")).strip().lower()
        if kind not in SENSITIVITY:
            raise PolicyError(f"identity[{i}]: unknown kind '{kind}'. Use one of: {', '.join(KINDS)}")
        values = _as_list(raw.get("values") or raw.get("value"))
        if not values:
            raise PolicyError(f"identity[{i}] ({kind}) has no values")
        aid = str(raw.get("id") or f"{kind}{i + 1}")
        if aid in seen:
            raise PolicyError(f"duplicate attribute id '{aid}'")
        seen.add(aid)
        forbidden = _as_list(raw.get("forbidden")) if "forbidden" in raw else list(DEFAULT_FORBIDDEN)
        near = _as_list(raw.get("near"))
        describe = str(raw.get("describe") or "").strip()
        try:
            window = int(raw.get("window", 25))
        except (TypeError, ValueError):
            raise PolicyError(f"identity[{i}].window must be a number of words")
        if kind == "pattern":
            from .watch import validate_pattern
            for v in values:
                err = validate_pattern(v)
                if err:
                    raise PolicyError(f"identity[{i}] ({aid}): bad pattern {v!r}: {err}")
        if kind == "topic" and not near and not describe:
            raise PolicyError(f"identity[{i}] ({aid}): a topic needs 'near' signal words or a 'describe' sentence")
        attrs.append(Attribute(
            id=aid, kind=kind, values=values,
            expected=_as_list(raw.get("expected")),
            forbidden=forbidden,
            sensitivity=raw.get("sensitivity"),
            fuzzy=bool(raw.get("fuzzy", True)),
            near=near, window=max(1, window), describe=describe, typos=bool(raw.get("typos", False)),
        ))
    if not attrs:
        raise PolicyError("policy has no identity attributes to watch")

    settings = Settings()
    for k, v in (data.get("settings") or {}).items():
        if hasattr(settings, k):
            cur = getattr(settings, k)
            try:
                setattr(settings, k, type(cur)(v) if not isinstance(cur, bool) else _to_bool(v))
            except (TypeError, ValueError):
                raise PolicyError(f"settings.{k}: bad value {v!r}")
    if settings.brain not in ("auto", "on", "off"):
        raise PolicyError("settings.brain must be auto, on or off")
    if settings.unlisted not in ("unexpected", "expected"):
        raise PolicyError("settings.unlisted must be 'unexpected' or 'expected'")
    if settings.search_provider not in ("duckduckgo", "brave", "searxng"):
        raise PolicyError("settings.search_provider must be duckduckgo, brave or searxng")
    if settings.breach_provider not in ("xposedornot", "hibp"):
        raise PolicyError("settings.breach_provider must be xposedornot or hibp")
    logins = []
    for i, lg in enumerate(data.get("logins") or []):
        if isinstance(lg, str):
            lg = {"url": lg}
        if not isinstance(lg, dict) or not str(lg.get("url", "")).startswith(("http://", "https://")):
            raise PolicyError(f"logins[{i}] needs a url (the site's login page)")
        m = str(lg.get("method", "browser"))
        if m not in ("browser", "form"):
            raise PolicyError(f"logins[{i}].method must be browser or form")
        logins.append({"url": str(lg["url"]), "method": m})
    return Policy(owner=owner, attributes=attrs, sites=_as_list(data.get("sites")),
                  settings=settings, path=path, logins=logins, about=str(data.get("about") or "").strip())


def _to_bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def load_policy(path: str) -> Policy:
    if not os.path.exists(path):
        raise PolicyError(f"policy file not found: {path} (create one with: reconcti init)")
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return policy_from_dict(data, path=path)


def policy_to_dict(p: Policy) -> Dict[str, Any]:
    out: Dict[str, Any] = {"owner": p.owner, "identity": []}
    if p.about:
        out["about"] = p.about
    for a in p.attributes:
        d: Dict[str, Any] = {"id": a.id, "kind": a.kind, "values": a.values,
                             "expected": a.expected, "forbidden": a.forbidden}
        if a.sensitivity is not None:
            d["sensitivity"] = a.sensitivity
        if not a.fuzzy:
            d["fuzzy"] = False
        if a.typos:
            d["typos"] = True
        if a.kind == "topic":
            if a.near:
                d["near"] = a.near
            d["window"] = a.window
            if a.describe:
                d["describe"] = a.describe
        out["identity"].append(d)
    out["sites"] = p.sites
    if p.logins:
        out["logins"] = p.logins
    out["settings"] = dict(p.settings.__dict__)
    return out


def save_policy(p: Policy, path: str) -> None:
    write_private(path, yaml.safe_dump(policy_to_dict(p), sort_keys=False, allow_unicode=True))


def write_private(path: str, text: str) -> None:
    """Write a file readable only by the owner: the policy holds personal data."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


# ---------------------------------------------------------------- rule matching

def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def rule_matches(rule: str, url: str, categories: List[str]) -> bool:
    rule = rule.strip().lower()
    if not rule:
        return False
    if rule == "*":
        return True
    if rule == "onion":
        rule = "category:onion"
    if rule.startswith("category:"):
        return rule.split(":", 1)[1] in categories
    host = host_of(url)
    if "/" in rule or "*" in rule or "?" in rule:
        parsed = urlparse(url)
        target = (parsed.hostname or "").lower() + (parsed.path or "/")
        pat = rule.split("://", 1)[-1]
        if fnmatch.fnmatch(target, pat) or fnmatch.fnmatch(target.rstrip("/"), pat.rstrip("/")):
            return True
        # allow "example.org/staff/*" to match subdomains too
        return fnmatch.fnmatch(target, "*." + pat)
    rule = rule.lstrip(".")
    return host == rule or host.endswith("." + rule)


def first_match(rules: List[str], url: str, categories: List[str]) -> Optional[str]:
    for r in rules:
        if rule_matches(r, url, categories):
            return r
    return None


EXAMPLE_POLICY = """\
# reconCTI exposure policy. Keep this file private: it lists your own data.
# For every attribute, say where you EXPECT it to appear and where it must NEVER appear.
# Rules: a domain (covers subdomains), a URL glob (uni.ac.uk/staff/*),
# category:<name> (paste, breach, data_broker, forum, social, code, academic,
# news, search, onion, cloud_doc, gov, personal_site), "onion", or "*".
owner: Jane Doe
identity:
  - id: name
    kind: name
    values: ["Jane Doe", "Jane A. Doe"]
    expected: ["uni.example.ac.uk", "category:academic", "linkedin.com"]
    forbidden: ["category:paste", "category:breach", "category:data_broker", "onion"]
  - id: work_email
    kind: email
    values: ["jane.doe@uni.example.ac.uk"]
    expected: ["uni.example.ac.uk/staff/*", "category:academic"]
    forbidden: ["category:paste", "category:breach", "category:code", "onion"]
  - id: personal_email
    kind: email
    values: ["janedoe1990@example.com"]
    expected: []
    forbidden: ["*"]
  - id: mobile
    kind: phone
    values: ["+44 7700 900123"]
    forbidden: ["*"]
  - id: dob
    kind: dob
    values: ["1990-04-12"]
    forbidden: ["*"]
  - id: handle
    kind: username
    values: ["jdoe_sec"]
    expected: ["github.com", "category:social"]
    forbidden: ["category:paste", "category:breach", "onion"]
  - id: employer
    kind: employer
    values: ["University of Example"]
    expected: ["*"]
    forbidden: []
sites:            # places to crawl directly (surface or .onion)
  - https://uni.example.ac.uk/staff/jane-doe
logins:           # optional: sites to scan with YOUR login (you log in yourself; nothing is saved)
  # - {url: "https://forum.example/login", method: browser}
settings:
  depth: 2
  max_pages: 60
  discovery: true          # search the web for your values
  discovery_onion: false   # search Ahmia's onion index (needs Tor to visit results)
  use_tor: false           # set true and run Tor on 127.0.0.1:9050 for .onion sites
  breach_lookup: false     # ask XposedOrNot about your emails (sends them to that service)
  ai: false                # local, free LLM check via Ollama (ollama pull llama3.2:3b)
  ocr: false               # read text inside images and scanned PDFs (pip install rapidocr_onnxruntime pypdfium2)
  search_provider: duckduckgo   # or brave (API key asked at scan time) or searxng (your own instance)
  unlisted: unexpected
"""
