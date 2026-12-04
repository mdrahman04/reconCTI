"""Verdict engine: judge each exposure against the owner's declared policy and its context.

Verdicts (most to least serious):
    compromise   breach-shaped evidence: combo list, dump, a secret next to your email/username
    violation    found in a context the owner said it must never appear
    unexpected   no rule covers it; the owner should review it (and can add a rule)
    expected     found where the owner said it belongs; feeds only the mosaic score
    not_you      the optional local AI judged that the page is about someone else
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .attack import AttackKB
from .context import Context
from .detect import Hit, PageScan, snippet
from .policy import Attribute, Policy, first_match
from .store import fingerprint

VERDICT_ORDER = ["compromise", "violation", "unexpected", "expected", "not_you"]
VERDICT_FACTOR = {"compromise": 1.0, "violation": 0.8, "unexpected": 0.45, "expected": 0.1, "not_you": 0.0}

# What an adversary does with each kind of data (real Enterprise ATT&CK IDs, validated
# against the live knowledge base at run time; unknown IDs are dropped).
KIND_TECHNIQUES: Dict[str, List[str]] = {
    "name": ["T1589.003"],
    "email": ["T1589.002", "T1598", "T1566"],
    "phone": ["T1589", "T1598.004", "T1566.004"],
    "username": ["T1589", "T1593.001"],
    "address": ["T1589", "T1591.001"],
    "dob": ["T1589"],
    "national_id": ["T1589"],
    "passport": ["T1589"],
    "card": ["T1589"],
    "bank_account": ["T1589"],
    "password": ["T1589.001", "T1078", "T1110.004"],
    "employer": ["T1591", "T1591.004"],
    "other": ["T1589"],
    "keyword": ["T1593", "T1591"],
    "pattern": ["T1552", "T1589.001", "T1583.001"],
    "topic": ["T1597", "T1591"],
}
PERSONAL = {"name", "email", "phone", "username", "address", "dob", "national_id", "passport", "card",
            "bank_account", "employer", "password", "other"}
# Where the adversary would find it.
CONTEXT_TECHNIQUES: Dict[str, List[str]] = {
    "paste": ["T1593"],
    "breach": ["T1597.002", "T1597"],
    "onion": ["T1597"],
    "data_broker": ["T1597.002"],
    "social": ["T1593.001"],
    "search": ["T1593.002"],
    "code": ["T1593.003"],
    "personal_site": ["T1594"],
}
COMPROMISE_TECHNIQUES = ["T1589.001", "T1078", "T1110.004", "T1586"]


def techniques_for(kind: str, ctx: Context, verdict: str, kb: AttackKB, expected_rule: Optional[str]) -> List[Dict]:
    ids: List[str] = list(KIND_TECHNIQUES.get(kind, ["T1589"]))
    cat_ids: List[str] = []
    for c in ctx.categories:
        cat_ids += CONTEXT_TECHNIQUES.get(c, [])
    if expected_rule and not expected_rule.startswith("category:") and expected_rule != "*":
        cat_ids.append("T1594")      # an owner-controlled / owner-sanctioned site
    ids += cat_ids or ["T1593"]
    if verdict == "compromise":
        ids += COMPROMISE_TECHNIQUES
    out = []
    for tid in dict.fromkeys(ids):
        t = kb.get(tid)
        if not t:
            continue
        out.append({"id": tid, "name": t["name"], "parent": t.get("parent_name"),
                    "tactics": t.get("tactics", []), "url": t.get("url"),
                    "mitigations": [m["id"] + " " + m["name"] for m in t.get("mitigations", [])[:4]]})
    return out


def actions_for(attr: Attribute, verdict: str, ctx: Context) -> List[str]:
    a: List[str] = []
    cats = ctx.categories if verdict not in ("expected", "not_you") else []
    if verdict == "compromise":
        if attr.kind in ("email", "username"):
            a += ["Change the password of every account that uses this login, starting with email and banking.",
                  "Turn on app- or key-based MFA (not SMS) for those accounts.",
                  "Check whether a password you still use is known to be breached: reconcti pwcheck "
                  "(only a 5-character hash prefix leaves your machine)."]
        a.append("Save the URL and a screenshot as evidence, then report the post to the site's abuse contact.")
    if "paste" in cats:
        a.append("Ask the paste site to remove it (most have a 'report abuse' link).")
    if "data_broker" in cats:
        a.append("Send the broker an erasure/opt-out request (UK/EU GDPR Art. 17; California CCPA delete request).")
    if "code" in cats:
        a.append("Remove it from the repository history (e.g. git filter-repo) and rotate any secrets it exposed.")
    if "social" in cats and verdict in ("violation", "unexpected"):
        a.append("Delete the post or tighten the profile's audience settings.")
    if "onion" in cats or "breach" in cats:
        a.append("Do not download or buy the data. Treat the listed details as known to attackers.")
    if attr.kind == "phone" and verdict in ("compromise", "violation"):
        a.append("Ask your mobile carrier for a SIM-swap/port-out PIN.")
    if attr.kind in ("dob", "national_id", "passport", "address") and verdict in ("compromise", "violation"):
        a.append("Consider a credit freeze or fraud alert with the credit reference agencies.")
    if attr.kind in ("card", "bank_account") and verdict in ("compromise", "violation"):
        a.append("Call your bank and ask for the card/account to be replaced.")
    if verdict == "unexpected":
        a.append(f"If this is fine, add \"{ctx.host}\" to the 'expected' list of '{attr.id}' in your policy; "
                 f"otherwise add it to 'forbidden' and request removal.")
    if verdict == "expected":
        a.append("No action needed on its own. See the mosaic section for what it enables in combination.")
    return list(dict.fromkeys(a))


def _own_site(policy: Policy, ctx: Context) -> None:
    """A site whose domain spells your name or handle (janedoe.dev, jdoe.blogspot.com) is your own site,
    unless a firmer signal already said what it is."""
    firm = [c for c in ctx.categories if c not in ("other", "personal_site")]
    if "personal_site" in ctx.categories or any(s.split(":")[0] in firm and "wording" not in s for s in ctx.signals):
        return
    import re as _re
    from .variants import fold
    host = ctx.host.lower()
    labels = host.split(".")
    label = labels[0] if labels[0] not in ("www", "blog") or len(labels) < 3 else labels[1]
    label = _re.sub(r"[^a-z0-9]", "", label)
    toks = set()
    for a in policy.attributes:
        if a.kind in ("name", "username"):
            for v in a.values:
                words = [w for w in _re.findall(r"[a-z0-9]+", fold(v).lower()) if len(w) >= 3]
                toks |= set(words)
                if a.kind == "username":
                    toks.add(_re.sub(r"[^a-z0-9]", "", fold(v).lower()))
                else:
                    toks.add("".join(words))
    toks |= {_re.sub(r"[^a-z0-9]", "", fold(policy.owner or "").lower())}
    toks = {t for t in toks if len(t) >= 4}
    if label and any(t in label or (len(label) >= 6 and label in t) for t in toks):
        ctx.categories[:] = ["personal_site"] + [c for c in ctx.categories if c not in ("other",)]
        ctx.signals.append("personal_site: the domain spells your name or handle")


def judge_page(policy: Policy, url: str, ctx: Context, scan: PageScan, text: str, kb: AttackKB) -> List[Dict[str, Any]]:
    """One finding per (watched attribute, page)."""
    _own_site(policy, ctx)
    by_attr: Dict[str, List[Hit]] = {}
    for h in scan.hits:
        by_attr.setdefault(h.attr_id, []).append(h)
    kinds_here = {h.kind for h in scan.hits if h.confidence >= 0.75 and h.kind in PERSONAL}
    sensitive_assoc = [x for x in scan.associated if x.kind in ("password", "card", "dob", "phone")]
    findings = []
    for attr_id, hits in by_attr.items():
        attr = policy.attribute(attr_id)
        if attr is None:
            continue
        best = max(hits, key=lambda h: h.confidence)
        reasons: List[str] = []
        conf = best.confidence
        # a name alone (no other watched attribute on the page) might be a namesake
        ambiguous = attr.kind == "name" and not (kinds_here - {"name"})
        if attr.kind == "name" and "employer" in kinds_here:
            reasons.append("your employer appears on the same page, which supports that this is you")
        if ambiguous:
            conf *= 0.7
            reasons.append("only your name appears here, so it may be someone else with the same name")

        exp_rule = first_match(attr.expected, url, ctx.categories)
        forb_rule = first_match(attr.forbidden, url, ctx.categories)
        breach_shaped = ctx.genre in ("combo_list", "dump") or "breach" in ctx.categories
        pw_near = any(x.kind == "password" for x in scan.associated)
        secret_next = attr.kind in ("email", "username") and (scan.credential_lines > 0 or pw_near)

        if secret_next or (breach_shaped and attr.kind not in ("name", "employer", "keyword", "topic")) or \
                (breach_shaped and attr.kind == "name" and len(kinds_here) > 1):
            verdict = "compromise"
            if scan.credential_lines and attr.kind in ("email", "username"):
                reasons.append(f"{scan.credential_lines} line(s) pair your {attr.kind} with what looks like a secret")
            elif secret_next:
                reasons.append(f"a password/secret appears right next to your {attr.kind}")
            if breach_shaped:
                reasons.append(f"the page looks like breach data ({ctx.genre.replace('_', ' ')}, "
                               f"{', '.join(ctx.categories)})")
        elif forb_rule and not (exp_rule and _more_specific(exp_rule, forb_rule)):
            verdict = "violation"
            reasons.append(f"found in a context you forbade for '{attr.id}' (rule: {forb_rule})")
        elif exp_rule:
            verdict = "expected"
            reasons.append(f"matches a context you expect for '{attr.id}' (rule: {exp_rule})")
        elif policy.settings.unlisted == "expected":
            verdict = "expected"
            reasons.append("no rule covers this site; your policy treats unlisted sites as expected")
        else:
            verdict = "unexpected"
            reasons.append("no expected or forbidden rule covers this site")
        reasons.append(f"source looks like: {', '.join(ctx.categories)}; page type: {ctx.genre.replace('_', ' ')}")
        if best.variant not in ("exact name", "exact email", "exact", "username", "full address"):
            reasons.append(f"matched as a variant: {best.variant} ('{best.text[:60]}')")

        base = attr.weight
        bonus = 0
        if verdict != "expected":
            bonus += 5 * max(0, len(kinds_here) - 1)
            bonus += min(15, 5 * len(sensitive_assoc))
        sev = (base * VERDICT_FACTOR[verdict] + bonus) * (0.5 + 0.5 * conf)
        if verdict == "compromise":
            sev = max(sev, 70)
        findings.append({
            "fingerprint": fingerprint(attr_id, url),
            "attr_id": attr_id, "kind": attr.kind, "url": url, "host": ctx.host,
            "categories": ctx.categories, "genre": ctx.genre, "verdict": verdict,
            "severity": int(round(min(100, sev))), "confidence": round(conf, 2),
            "rule": forb_rule if verdict == "violation" else exp_rule,
            "variant": best.variant, "snippet": snippet(text, scan.hits, best),
            "techniques": techniques_for(attr.kind, ctx, verdict, kb, exp_rule),
            "reasons": reasons, "actions": actions_for(attr, verdict, ctx),
            "associated": [x.__dict__ for x in scan.associated],
            "ai": [], "ambiguous": ambiguous, "signals": ctx.signals,
        })
    return findings


def _more_specific(expected_rule: str, forbidden_rule: str) -> bool:
    """An explicit domain/URL 'expected' rule beats a broad category/wildcard 'forbidden' rule.

    e.g. expected: [uni.ac.uk/staff/*] with forbidden: ["*"] -> the staff page is expected."""
    def rank(r: str) -> int:
        r = r.strip().lower()
        if r == "*":
            return 0
        if r.startswith("category:") or r == "onion":
            return 1
        if "/" in r:
            return 3
        return 2
    return rank(expected_rule) > rank(forbidden_rule)
