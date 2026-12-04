"""Glue for the in-browser demo (runs inside Pyodide). Uses reconCTI's real detection,
context, verdict and mosaic modules; only ATT&CK lookups use a small bundled subset."""
import json

import yaml

from reconcti import graph, suggest
from reconcti.attack import kb
from reconcti.context import classify, register_domains
from reconcti.detect import Detector
from reconcti.engine import VERDICT_ORDER, judge_page
from reconcti.mosaic import analyse
from reconcti.policy import policy_from_dict, policy_to_dict

_policy = None


def set_categories(js: str) -> None:
    register_domains(json.loads(js))


def load(yaml_text: str) -> str:
    """Parse the rules; return attributes + suggestions, or an error."""
    global _policy
    try:
        _policy = policy_from_dict(yaml.safe_load(yaml_text) or {})
    except Exception as e:  # shown to the user
        return json.dumps({"error": f"{e.__class__.__name__}: {e}"})
    return json.dumps({"owner": _policy.owner,
                       "attrs": [{"id": a.id, "kind": a.kind} for a in _policy.attributes],
                       "suggestions": suggest.suggestions(_policy)})


def toggle(attr_id: str, rule: str, side: str, on: bool) -> str:
    suggest.toggle(_policy, attr_id, rule, side, bool(on))
    d = policy_to_dict(_policy)
    d.pop("settings", None)
    return yaml.safe_dump(d, sort_keys=False, allow_unicode=True)


def scan(pages_json: str) -> str:
    pages = json.loads(pages_json)
    det = Detector(_policy)
    k = kb()
    findings = []
    for p in pages:
        text, url = p["text"], p["url"]
        s = det.scan(text)
        if not s.hits:
            continue
        ctx = classify(url, text, p.get("content_type") or "text/html")
        findings.extend(judge_page(_policy, url, ctx, s, text, k))
    findings.sort(key=lambda f: (VERDICT_ORDER.index(f["verdict"]), -f["severity"]))
    for i, f in enumerate(findings):
        f["id"] = i + 1
        f["is_new"] = False
    mosaic = analyse(findings, k)
    run = {"mosaic": mosaic}
    counts = {v: sum(1 for f in findings if f["verdict"] == v) for v in VERDICT_ORDER}
    return json.dumps({"findings": findings, "mosaic": mosaic, "counts": counts,
                       "graph": graph.build(run, findings, _policy)}, default=str)
