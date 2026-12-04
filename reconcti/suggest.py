"""Suggested allow/block rules, so people don't start their policy from a blank page.

These are places people COMMONLY allow, not places that are "safe": whether a site
is fine is the owner's call. Every suggestion can be switched on or off.
"""
from __future__ import annotations

from typing import Any, Dict, List

from .policy import Attribute, Policy

COMMON_ALLOW: Dict[str, List[Dict[str, str]]] = {
    "professional": [
        {"rule": "linkedin.com", "label": "LinkedIn", "why": "public professional profile"},
        {"rule": "orcid.org", "label": "ORCID", "why": "researcher ID"},
        {"rule": "scholar.google.com", "label": "Google Scholar", "why": "publication profile"},
        {"rule": "researchgate.net", "label": "ResearchGate", "why": "research profile"},
        {"rule": "category:academic", "label": "Universities and journals", "why": "staff pages, papers"},
        {"rule": "github.com", "label": "GitHub", "why": "code profile (not for emails in code)"},
        {"rule": "gitlab.com", "label": "GitLab", "why": "code profile"},
    ],
    "social": [
        {"rule": "x.com", "label": "X", "why": "only if your profile is public by choice"},
        {"rule": "bsky.app", "label": "Bluesky", "why": "only if your profile is public by choice"},
        {"rule": "mastodon.social", "label": "Mastodon", "why": "only if your profile is public by choice"},
        {"rule": "instagram.com", "label": "Instagram", "why": "only if your profile is public by choice"},
        {"rule": "category:social", "label": "Any social network", "why": "broad: covers all known social sites"},
    ],
    "public_record": [
        {"rule": "find-and-update.company-information.service.gov.uk", "label": "Companies House",
         "why": "UK company officers are public by law (it can show a correspondence address)"},
        {"rule": "category:news", "label": "News sites", "why": "articles that quote you"},
    ],
}

COMMON_BLOCK: List[Dict[str, str]] = [
    {"rule": "category:paste", "label": "Paste sites", "why": "where dumps and doxxes are posted"},
    {"rule": "category:breach", "label": "Breach forums and markets", "why": "stolen data is traded there"},
    {"rule": "category:data_broker", "label": "People-search / data brokers", "why": "sell profiles; you can opt out"},
    {"rule": "onion", "label": "Dark-web (.onion) sites", "why": "rarely a legitimate place for your data"},
    {"rule": "category:code", "label": "Code and config files", "why": "emails and keys leak in repos"},
    {"rule": "category:cloud_doc", "label": "Shared documents", "why": "open Google Docs, Dropbox links"},
    {"rule": "*", "label": "Everywhere", "why": "for data that should never be public"},
]

# Which groups to offer, and what to switch on by default, per kind of data.
BY_KIND: Dict[str, Dict[str, Any]] = {
    "name": {"allow": ["professional", "social", "public_record"],
             "allow_on": ["category:academic", "linkedin.com", "orcid.org"],
             "block_on": ["category:paste", "category:breach", "category:data_broker", "onion"]},
    "employer": {"allow": [], "allow_on": [], "block_on": []},
    "email": {"allow": ["professional"], "allow_on": [],
              "block_on": ["category:paste", "category:breach", "category:data_broker", "onion", "category:code"]},
    "username": {"allow": ["professional", "social"], "allow_on": ["github.com"],
                 "block_on": ["category:paste", "category:breach", "onion"]},
}
NEVER = {"block_on": ["*"]}


def employer_domain(policy: Policy, attr: Attribute) -> List[str]:
    """Guess the employer's site from a work-looking email (not from webmail providers)."""
    webmail = ("gmail.", "googlemail.", "outlook.", "hotmail.", "live.", "yahoo.", "icloud.", "me.com", "proton",
               "gmx.", "aol.", "mail.com", "yandex.", "zoho.", "fastmail.", "tutanota", "mailbox.")
    out = []
    for a in policy.attributes:
        if a.kind != "email":
            continue
        for v in a.values:
            dom = v.rsplit("@", 1)[-1].lower()
            if not any(w in dom for w in webmail):
                out.append(dom)
    return list(dict.fromkeys(out))


def suggestions(policy: Policy) -> Dict[str, Dict[str, Any]]:
    """Per attribute: {"allow": [{rule,label,why,group,on}], "block": [...]}; `on` = already in the policy."""
    out: Dict[str, Dict[str, Any]] = {}
    for a in policy.attributes:
        conf = BY_KIND.get(a.kind, NEVER)
        allow: List[Dict[str, Any]] = []
        for dom in employer_domain(policy, a):
            if a.kind in ("name", "email", "employer", "username"):
                allow.append({"rule": dom, "label": f"Your employer ({dom})", "why": "guessed from your work email",
                              "group": "yours"})
        for g in conf.get("allow", []):
            for item in COMMON_ALLOW[g]:
                allow.append(dict(item, group=g))
        block = [dict(b) for b in COMMON_BLOCK]
        for item in allow:
            item["on"] = item["rule"] in a.expected
        for item in block:
            item["on"] = item["rule"] in a.forbidden
        out[a.id] = {"kind": a.kind, "allow": allow, "block": block,
                     "default_allow": conf.get("allow_on", []), "default_block": conf.get("block_on", [])}
    return out


def toggle(policy: Policy, attr_id: str, rule: str, side: str, on: bool) -> None:
    """Switch one rule on/off in an attribute's expected ('allow') or forbidden ('block') list."""
    a = policy.attribute(attr_id)
    if a is None:
        raise KeyError(attr_id)
    target = a.expected if side == "allow" else a.forbidden
    other = a.forbidden if side == "allow" else a.expected
    if on:
        if rule not in target:
            target.append(rule)
        if rule in other and rule != "*":
            other.remove(rule)
    elif rule in target:
        target.remove(rule)
