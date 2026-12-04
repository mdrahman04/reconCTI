"""Stand-alone HTML and JSON reports for a run (the web UI renders the same data live)."""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .store import Store

HERE = os.path.dirname(__file__)
TEMPLATES = os.path.join(HERE, "web", "templates")
STATIC = os.path.join(HERE, "web", "static")

VERDICT_LABEL = {
    "compromise": "COMPROMISE", "violation": "POLICY VIOLATION", "unexpected": "UNEXPECTED",
    "expected": "EXPECTED", "not_you": "NOT YOU",
}


def env() -> Environment:
    e = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html"]))
    e.filters["ts"] = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "-"
    e.globals["VERDICT_LABEL"] = VERDICT_LABEL
    return e


def run_bundle(store: Store, run_id: int) -> Dict[str, Any]:
    run = store.run(run_id)
    if not run:
        raise KeyError(f"run {run_id} not found")
    findings = store.findings(run_id)
    gone = []
    prev = (run.get("stats") or {}).get("previous_run")
    if prev:
        gone = store.gone_since(run_id, prev)
    return {"run": run, "findings": findings, "gone": gone}


def render_html(store: Store, run_id: int) -> str:
    b = run_bundle(store, run_id)
    with open(os.path.join(STATIC, "atlas.css"), encoding="utf-8") as f:
        css = f.read()
    return env().get_template("findings.html").render(css=css, standalone=True, **b)


def write_html(store: Store, run_id: int, path: str) -> str:
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_html(store, run_id))
    return path


def write_json(store: Store, run_id: int, path: str) -> str:
    b = run_bundle(store, run_id)
    b["run"].pop("log", None)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(b, f, indent=2, default=str)
    return path
