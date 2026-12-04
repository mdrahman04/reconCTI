"""Defender-side mosaic (aggregation) risk.

Recent attack research (AutoProfiler 2025, PrivacyIceberg 2026, GraphProfiler) shows
LLM agents combine individually harmless public facts into an attack-ready profile.
This module runs that reasoning for the defender: given everything found about the
owner, including exposures the owner explicitly allowed, which attack "recipes" are
complete, which exposures complete them, and which few removals would break the most.
"""
from __future__ import annotations

from typing import Any, Dict, List, Set

# Each recipe: a list of requirement groups; every group must be satisfied by any of its kinds.
RECIPES: List[Dict[str, Any]] = [
    {"id": "credential_stuffing", "title": "Account takeover with leaked credentials",
     "needs": [["email", "username"], ["password"]], "weight": 0.95,
     "techniques": ["T1110.004", "T1078"],
     "why": "a login plus a leaked password is all an attacker needs to try your accounts"},
    {"id": "sim_swap", "title": "SIM-swap / phone-number takeover pretext",
     "needs": [["name"], ["phone"], ["dob", "address"]], "weight": 0.7,
     "techniques": ["T1111", "T1598.004"],
     "why": "carriers often verify callers with name, number and date of birth or address"},
    {"id": "account_recovery", "title": "Account-recovery / knowledge-based authentication bypass",
     "needs": [["name"], ["email"], ["dob", "address", "phone"]], "weight": 0.65,
     "techniques": ["T1586", "T1078"],
     "why": "password-reset flows and support desks ask for exactly these details"},
    {"id": "identity_fraud", "title": "Identity / new-account fraud",
     "needs": [["name"], ["dob"], ["national_id", "passport", "address"]], "weight": 0.8,
     "techniques": ["T1589"],
     "why": "credit and account applications rely on name, birth date and an ID or address"},
    {"id": "spear_phishing", "title": "Targeted spear-phishing",
     "needs": [["name"], ["email"], ["employer"]], "weight": 0.45,
     "techniques": ["T1566", "T1598"],
     "why": "knowing your role and employer makes a convincing work-themed lure"},
    {"id": "vishing", "title": "Voice phishing (vishing) pretext",
     "needs": [["name"], ["phone"], ["employer", "email"]], "weight": 0.45,
     "techniques": ["T1598.004", "T1566.004"],
     "why": "a caller who knows your name, number and workplace sounds legitimate"},
    {"id": "doxxing", "title": "Doxxing / physical-safety risk",
     "needs": [["name"], ["address"]], "weight": 0.6,
     "techniques": ["T1591.001"],
     "why": "name plus home address lets anyone locate you"},
    {"id": "payment_fraud", "title": "Payment-card or bank fraud",
     "needs": [["name"], ["card", "bank_account"]], "weight": 0.85,
     "techniques": ["T1589"],
     "why": "card or account numbers tied to your name are directly usable for fraud"},
]

REMOVABILITY = {"compromise": 1, "violation": 2, "unexpected": 3, "expected": 9}


def _sources(findings: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """kind -> list of {url, verdict} that expose it (findings plus associated PII next to them)."""
    src: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        if f["verdict"] == "not_you" or f.get("confidence", 1) < 0.5:
            continue
        src.setdefault(f["kind"], []).append({"url": f["url"], "verdict": f["verdict"], "attr": f["attr_id"]})
        for a in f.get("associated") or []:
            k = a.get("kind")
            if k in ("password", "dob", "card", "phone"):
                src.setdefault(k, []).append({"url": f["url"], "verdict": "compromise" if k == "password"
                                              else f["verdict"], "attr": f"(next to {f['attr_id']})"})
    for k, v in src.items():
        seen: Set[str] = set()
        src[k] = [x for x in v if not (x["url"] in seen or seen.add(x["url"]))]
    return src


def analyse(findings: List[Dict[str, Any]], kb=None) -> Dict[str, Any]:
    src = _sources(findings)
    chains = []
    for r in RECIPES:
        groups = []
        complete = True
        for g in r["needs"]:
            urls = [dict(x, kind=k) for k in g for x in src.get(k, [])]
            if not urls:
                complete = False
                break
            groups.append({"kinds": g, "sources": urls})
        if not complete:
            continue
        only_expected = all(all(s["verdict"] == "expected" for s in grp["sources"]) for grp in groups)
        # cheapest way to break the chain: the group whose sources are fewest / most removable
        def cost(grp):
            return sum(REMOVABILITY.get(s["verdict"], 5) for s in grp["sources"])
        cut = min(groups, key=cost)
        techs = []
        for tid in r["techniques"]:
            t = kb.get(tid) if kb else None
            techs.append({"id": tid, "name": t["name"] if t else tid, "url": t.get("url") if t else None})
        chains.append({
            "id": r["id"], "title": r["title"], "why": r["why"], "weight": r["weight"],
            "only_expected": only_expected,
            "groups": [{"kinds": g["kinds"], "sources": g["sources"][:8]} for g in groups],
            "break_by": {"kinds": cut["kinds"], "remove": list(dict.fromkeys(s["url"] for s in cut["sources"]))[:10],
                         "includes_expected": any(s["verdict"] == "expected" for s in cut["sources"])},
            "techniques": techs,
        })
    chains.sort(key=lambda c: -c["weight"])
    score = 0.0
    for c in chains:
        score = 1 - (1 - score) * (1 - c["weight"] * 0.8)
    # which single URLs participate in the most chains
    hub: Dict[str, int] = {}
    for c in chains:
        for u in set(c["break_by"]["remove"]):
            hub[u] = hub.get(u, 0) + 1
    top = sorted(hub.items(), key=lambda kv: -kv[1])[:5]
    return {
        "score": int(round(score * 100)),
        "exposed_kinds": sorted(src),
        "chains": chains,
        "top_removals": [{"url": u, "breaks": n} for u, n in top],
        "note": ("Chains marked 'from allowed exposures only' are built entirely from places you said were fine. "
                 "Each piece is acceptable alone; together they enable the attack."),
    }
