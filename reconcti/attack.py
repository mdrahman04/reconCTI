"""Live MITRE ATT&CK knowledge base.

v1 shipped a hand-written mitre.json with invented techniques. v2 downloads the
official Enterprise ATT&CK STIX 2.1 bundle (GitHub mirror by default, or MITRE's
TAXII 2.1 server), builds a compact local index, and refreshes it when it is
older than ``max_age_days``. A small snapshot generated from the real bundle
ships with the package so the tool still works offline.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional

import requests

from .store import home_dir

GITHUB_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")
TAXII_ROOT = "https://attack-taxii.mitre.org/api/v21/"
TAXII_ACCEPT = "application/taxii+json;version=2.1"
BUNDLED = os.path.join(os.path.dirname(__file__), "data", "attack_snapshot.json")


def cache_path() -> str:
    return os.path.join(home_dir(), "attack_index.json")


def build_index(objects: List[Dict[str, Any]]) -> Dict[str, Any]:
    techniques: Dict[str, Dict[str, Any]] = {}
    stix_to_tid: Dict[str, str] = {}
    mitigations: Dict[str, Dict[str, str]] = {}
    version, modified = None, None
    for o in objects:
        t = o.get("type")
        if t == "x-mitre-collection":
            version = o.get("x_mitre_version")
            modified = o.get("modified")
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        refs = [r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if not refs:
            continue
        ext = refs[0].get("external_id")
        if t == "attack-pattern":
            desc = (o.get("description") or "").split("\n")[0]
            techniques[ext] = {
                "id": ext,
                "name": o.get("name"),
                "tactics": [p.get("phase_name") for p in o.get("kill_chain_phases", [])
                            if p.get("kill_chain_name") == "mitre-attack"],
                "url": refs[0].get("url"),
                "description": desc[:600],
                "mitigations": [],
            }
            stix_to_tid[o["id"]] = ext
        elif t == "course-of-action":
            mitigations[o["id"]] = {"id": ext, "name": o.get("name"), "url": refs[0].get("url")}
    for o in objects:
        if o.get("type") == "relationship" and o.get("relationship_type") == "mitigates" \
                and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            tid = stix_to_tid.get(o.get("target_ref"))
            mit = mitigations.get(o.get("source_ref"))
            if tid and mit and mit["id"].startswith("M"):
                if mit not in techniques[tid]["mitigations"]:
                    techniques[tid]["mitigations"].append(mit)
    # sub-techniques inherit parent name for display
    for tid, t in techniques.items():
        if "." in tid:
            parent = techniques.get(tid.split(".")[0])
            t["parent_name"] = parent["name"] if parent else None
    return {"version": version, "modified": modified, "fetched": int(time.time()),
            "source": None, "techniques": techniques}


def fetch_github(session: Optional[requests.Session] = None, timeout: int = 180) -> List[Dict[str, Any]]:
    s = session or requests.Session()
    r = s.get(GITHUB_URL, timeout=timeout)
    r.raise_for_status()
    return r.json()["objects"]


def fetch_taxii(session: Optional[requests.Session] = None, timeout: int = 60) -> List[Dict[str, Any]]:
    s = session or requests.Session()
    h = {"Accept": TAXII_ACCEPT}
    cols = s.get(TAXII_ROOT + "collections/", headers=h, timeout=timeout)
    cols.raise_for_status()
    cid = None
    for c in cols.json().get("collections", []):
        if "enterprise" in (c.get("title") or "").lower():
            cid = c["id"]
            break
    if not cid:
        raise RuntimeError("Enterprise ATT&CK collection not found on TAXII server")
    objects: List[Dict[str, Any]] = []
    url = f"{TAXII_ROOT}collections/{cid}/objects/"
    params: Dict[str, Any] = {}
    for _ in range(200):
        r = s.get(url, headers=h, params=params, timeout=timeout)
        r.raise_for_status()
        data = r.json()
        objects.extend(data.get("objects", []))
        if not data.get("more") or not data.get("next"):
            break
        params = {"next": data["next"]}
    return objects


def update(source: str = "github", session: Optional[requests.Session] = None) -> Dict[str, Any]:
    objects = fetch_taxii(session) if source == "taxii" else fetch_github(session)
    idx = build_index(objects)
    idx["source"] = source
    os.makedirs(os.path.dirname(cache_path()), exist_ok=True)
    with open(cache_path(), "w", encoding="utf-8") as f:
        json.dump(idx, f)
    return idx


class AttackKB:
    def __init__(self, index: Dict[str, Any], origin: str):
        self.index = index
        self.origin = origin
        self.techniques: Dict[str, Dict[str, Any]] = index.get("techniques", {})

    def get(self, tid: str) -> Optional[Dict[str, Any]]:
        return self.techniques.get(tid)

    def describe(self) -> str:
        v = self.index.get("version") or "?"
        when = self.index.get("fetched")
        age = f"{(time.time() - when) / 86400:.0f} days old" if when else "unknown age"
        return f"ATT&CK v{v} ({len(self.techniques)} techniques, {self.origin}, {age})"


_KB: Optional[AttackKB] = None


def load(auto_update: bool = False, max_age_days: int = 30, source: str = "github",
         log=print) -> AttackKB:
    """Return the freshest available knowledge base: cache -> live download -> bundled snapshot."""
    global _KB
    cp = cache_path()
    idx, origin = None, None
    if os.path.exists(cp):
        try:
            with open(cp, encoding="utf-8") as f:
                idx = json.load(f)
            origin = f"live cache from {idx.get('source') or 'github'}"
        except (OSError, ValueError):
            idx = None
    stale = idx is None or (time.time() - idx.get("fetched", 0)) > max_age_days * 86400
    if auto_update and stale:
        try:
            log(f"[*] Downloading the latest MITRE ATT&CK data ({source}) ...")
            idx = update(source)
            origin = f"live download from {source}"
        except Exception as e:  # network down, proxy, etc.
            log(f"[!] ATT&CK update failed ({e.__class__.__name__}: {e}); using the cached/bundled copy")
    if idx is None:
        with open(BUNDLED, encoding="utf-8") as f:
            idx = json.load(f)
        origin = "bundled offline snapshot"
    _KB = AttackKB(idx, origin)
    return _KB


def kb() -> AttackKB:
    return _KB or load()
