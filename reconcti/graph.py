"""Build the Exposure Atlas: a graph of you -> your data -> the sites that show it, plus attack chains."""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from .engine import VERDICT_ORDER
from .policy import Policy

KIND_SHORT = {"name": "name", "email": "email", "phone": "phone", "username": "handle", "address": "address",
              "dob": "birthday", "national_id": "ID no.", "passport": "passport", "card": "card",
              "bank_account": "bank acct", "employer": "employer", "password": "password", "other": "other"}


def _worst(vs: List[str]) -> str:
    return min(vs, key=VERDICT_ORDER.index) if vs else "expected"


def build(run: Dict[str, Any], findings: List[Dict[str, Any]], policy: Optional[Policy]) -> Dict[str, Any]:
    attrs: Dict[str, Dict[str, Any]] = {}
    hosts: Dict[str, Dict[str, Any]] = {}
    edges: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        a = attrs.setdefault(f["attr_id"], {"id": f["attr_id"], "kind": f["kind"],
                                             "label": f["attr_id"].replace("_", " "),
                                             "sub": KIND_SHORT.get(f["kind"], f["kind"]), "verdicts": []})
        a["verdicts"].append(f["verdict"])
        h = hosts.setdefault(f["host"], {"id": f["host"], "categories": f["categories"], "verdicts": [],
                                         "findings": []})
        h["verdicts"].append(f["verdict"])
        h["findings"].append({"id": f["id"], "attr": f["attr_id"], "verdict": f["verdict"],
                              "severity": f["severity"], "url": f["url"], "new": bool(f.get("is_new"))})
        key = f"{f['attr_id']}|{f['host']}"
        e = edges.setdefault(key, {"a": f["attr_id"], "h": f["host"], "verdicts": [], "max": 0})
        e["verdicts"].append(f["verdict"])
        e["max"] = max(e["max"], f["severity"])
    for coll in (attrs, hosts, edges):
        for x in coll.values():
            x["verdict"] = _worst(x.pop("verdicts"))
    for h in hosts.values():
        h["severity"] = max([x["severity"] for x in h["findings"]] or [0])
        h["findings"].sort(key=lambda x: -x["severity"])
    chains = []
    kind_attrs: Dict[str, List[str]] = {}
    for a in attrs.values():
        kind_attrs.setdefault(a["kind"], []).append(a["id"])
    for c in (run.get("mosaic") or {}).get("chains", []):
        groups = []
        for g in c["groups"]:
            hs = sorted({(urlparse(s["url"]).hostname or "").lower() for s in g["sources"]})
            groups.append({"kinds": g["kinds"], "hosts": hs,
                           "attrs": sorted({x for k in g["kinds"] for x in kind_attrs.get(k, [])})})
        chains.append({"id": c["id"], "title": c["title"], "why": c["why"], "only_expected": c["only_expected"],
                       "weight": c["weight"], "groups": groups,
                       "break_kinds": c["break_by"]["kinds"],
                       "break_hosts": sorted({(urlparse(u).hostname or "").lower() for u in c["break_by"]["remove"]}),
                       "techniques": c.get("techniques", [])})
    return {"attrs": list(attrs.values()), "hosts": list(hosts.values()), "edges": list(edges.values()),
            "chains": chains, "score": (run.get("mosaic") or {}).get("score", 0)}
