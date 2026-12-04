"""Optional, free, local AI verifier using Ollama (https://ollama.com).

Setup (one time):  install Ollama, then  `ollama pull llama3.2:3b`
Enable with settings.ai: true (or --ai). Nothing leaves the machine: the model runs locally.

The model is asked two narrow questions per finding, and its answer is advisory:
  1. Is this page about the owner, or about someone else with the same name?
  2. What kind of page is it (profile, news, forum post, breach/combo list, data broker, other)?
Rules stay in charge: the AI can mark a finding 'not_you' or raise an 'unexpected'
finding to 'compromise' only when it sees breach data, and every change is shown.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import requests

PROMPT = """You check results of a personal privacy scan. The owner is "{owner}".
Known facts about the owner: {facts}.
A web page at {host} contains this excerpt (some values masked):
---
{snippet}
---
The scan matched the owner's {kind} on this page.
Answer ONLY with JSON: {{"about_owner": "yes"|"no"|"unsure", "page_type": "profile"|"news"|"forum"|"breach_data"|"data_broker"|"directory"|"other", "reason": "<one short sentence>"}}
Say "no" only if the excerpt clearly describes a different person (different job, place or age than the known facts)."""


class LocalAI:
    def __init__(self, url: str, model: str, log=print, max_calls: int = 40):
        self.url = url.rstrip("/")
        self.model = model
        self.log = log
        self.max_calls = max_calls
        self.calls = 0
        self.available = self._check()

    def _check(self) -> bool:
        try:
            r = requests.get(self.url + "/api/tags", timeout=3)
            r.raise_for_status()
            names = [m.get("name", "") for m in r.json().get("models", [])]
            if not any(n == self.model or n.split(":")[0] == self.model.split(":")[0] for n in names):
                self.log(f"[!] Ollama is running but model '{self.model}' is missing: run `ollama pull {self.model}`")
                return False
            return True
        except (requests.RequestException, ValueError):
            self.log("[!] AI verifier is on but Ollama is not reachable at " + self.url +
                     " (install from https://ollama.com and run `ollama serve`). Continuing without AI.")
            return False

    def ask(self, owner: str, facts: str, host: str, kind: str, snippet: str) -> Optional[Dict[str, Any]]:
        if not self.available or self.calls >= self.max_calls:
            return None
        self.calls += 1
        prompt = PROMPT.format(owner=owner, facts=facts, host=host, kind=kind, snippet=snippet[:1200])
        try:
            r = requests.post(self.url + "/api/generate", timeout=120, json={
                "model": self.model, "prompt": prompt, "stream": False, "format": "json",
                "options": {"temperature": 0}})
            r.raise_for_status()
            out = json.loads(r.json().get("response", "{}"))
            if out.get("about_owner") not in ("yes", "no", "unsure"):
                return None
            return {"about_owner": out.get("about_owner"), "page_type": str(out.get("page_type", "other")),
                    "reason": str(out.get("reason", ""))[:300], "model": self.model}
        except (requests.RequestException, ValueError):
            return None


    def text(self, prompt: str, timeout: int = 90) -> Optional[str]:
        """Free-form answer (used by the dashboard's question panel)."""
        if not self.available:
            return None
        try:
            r = requests.post(self.url + "/api/generate", timeout=timeout, json={
                "model": self.model, "prompt": prompt, "stream": False, "options": {"temperature": 0.2}})
            r.raise_for_status()
            return (r.json().get("response") or "").strip()[:2000] or None
        except (requests.RequestException, ValueError):
            return None


def facts_for(policy) -> str:
    bits = []
    for a in policy.attributes:
        if a.kind in ("employer",):
            bits.append(f"works at {a.values[0]}")
    for a in policy.attributes:
        if a.kind == "username":
            bits.append(f"uses the handle {a.values[0]}")
    return "; ".join(bits) or "none given"


def review(findings: List[Dict[str, Any]], policy, ai: LocalAI, log=print) -> int:
    """Apply advisory AI review to the findings that benefit most. Returns number reviewed."""
    if not ai.available:
        return 0
    targets = [f for f in findings if f["verdict"] in ("unexpected", "violation") or f.get("ambiguous")]
    targets.sort(key=lambda f: -f["severity"])
    done = 0
    facts = facts_for(policy)
    for f in targets:
        res = ai.ask(policy.owner, facts, f["host"], f["kind"], f["snippet"])
        if not res:
            continue
        done += 1
        f["ai"] = [res]
        if res["about_owner"] == "no" and f["kind"] in ("name", "username", "employer"):
            f["reasons"].append(f"local AI ({res['model']}): probably a different person: {res['reason']}")
            f["verdict"] = "not_you"
            f["severity"] = 0
        elif res["about_owner"] == "yes" and f.get("ambiguous"):
            f["confidence"] = min(1.0, f["confidence"] / 0.7)
            f["reasons"].append(f"local AI ({res['model']}): the page is about you: {res['reason']}")
        elif res["page_type"] == "breach_data" and f["verdict"] == "unexpected":
            f["verdict"] = "compromise"
            f["severity"] = max(f["severity"], 70)
            f["reasons"].append(f"local AI ({res['model']}): page looks like breach data: {res['reason']}")
        else:
            f["reasons"].append(f"local AI ({res['model']}): {res['about_owner']} / {res['page_type']}: {res['reason']}")
    log(f"[+] local AI reviewed {done} finding(s)")
    return done
