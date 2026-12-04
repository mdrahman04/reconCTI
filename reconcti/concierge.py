"""Turn a scan into a short to-do list in plain language (the "Today" brief), draft
removal requests, and answer questions about the results.

Findings are grouped into tasks so the user acts once per site or per account,
not once per regex hit:
    secure    a login appears next to a password, or in breach data
    known     other data appears in breach data: treat it as known to attackers
    remove    data sits somewhere the user forbade: ask the site to remove it
    decide    no rule covers a site yet: allow it or forbid it (writes the policy)
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from .policy import Policy

KIND_LABEL = {
    "name": "name", "email": "email address", "phone": "phone number", "username": "username",
    "address": "home address", "dob": "date of birth", "national_id": "national ID number",
    "passport": "passport number", "card": "card number", "bank_account": "bank account number",
    "employer": "employer", "password": "password", "other": "details",
}


def _label(policy: Optional[Policy], attr_id: str, kind: str, reveal: bool = True) -> str:
    a = policy.attribute(attr_id) if policy else None
    if a and reveal and kind in ("email", "username"):
        return a.values[0]
    return KIND_LABEL.get(kind, kind)


def _join(items: List[str]) -> str:
    items = list(dict.fromkeys(items))
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def build_tasks(findings: List[Dict[str, Any]], mosaic: Dict[str, Any], policy: Optional[Policy],
                states: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    now = time.time()
    breaks: Dict[str, int] = {}
    for r in (mosaic or {}).get("top_removals", []):
        h = (urlparse(r["url"]).hostname or "").lower()
        breaks[h] = max(breaks.get(h, 0), r["breaks"])
    tasks: List[Dict[str, Any]] = []

    def add(key: str, **t: Any) -> None:
        st = states.get(key)
        t["key"] = key
        t["state"] = None
        if st:
            if st["state"] == "snoozed" and (st.get("until") or 0) > now:
                t["state"] = "snoozed"
            elif st["state"] != "snoozed":
                t["state"] = st["state"]
        tasks.append(t)

    live = [f for f in findings if f["verdict"] not in ("expected", "not_you")]
    # 1. secure accounts
    for f in [f for f in live if f["verdict"] == "compromise" and f["kind"] in ("email", "username")]:
        add(f"secure:{f['attr_id']}:{f['host']}", kind="secure", level="urgent", order=0,
            title=f"Change the password you used with {_label(policy, f['attr_id'], f['kind'])}",
            body=(f"It appears on {f['host']} " + ("next to what looks like a password. " if any(
                "secret" in r or "password" in r for r in f["reasons"]) else "inside what looks like breach data. ")
                + "Anyone can try it on your other accounts."),
            findings=[f], host=f["host"], attr_id=f["attr_id"])
    # 2. other data in breach data, grouped by site
    other_comp: Dict[str, List[Dict]] = {}
    for f in live:
        if f["verdict"] == "compromise" and f["kind"] not in ("email", "username"):
            other_comp.setdefault(f["host"], []).append(f)
    for host, fs in other_comp.items():
        kinds = _join([KIND_LABEL.get(f["kind"], f["kind"]) for f in fs])
        add(f"known:{host}", kind="known", level="urgent", order=1,
            title=f"Treat your {kinds} as known to attackers",
            body=f"They appear in what looks like breach data on {host}. Don't download it; follow the steps below.",
            findings=fs, host=host)
    # 3. removal requests, one per site
    viol: Dict[str, List[Dict]] = {}
    for f in live:
        if f["verdict"] == "violation":
            viol.setdefault(f["host"], []).append(f)
    for host, fs in viol.items():
        kinds = _join([KIND_LABEL.get(f["kind"], f["kind"]) for f in fs])
        nb = breaks.get(host, 0)
        rules = _join([f"“{(f.get('rule') or '').replace('category:', '').replace('*', 'never anywhere')}”" for f in fs])
        add(f"remove:{host}", kind="remove", level="high" if nb else "normal", order=2,
            title=f"Ask {host} to delete your {kinds}",
            body=f"Your rules for these say {rules}.", chain_breaks=nb, findings=fs, host=host)
    # 4. decisions, one per (site, attribute)
    for f in live:
        if f["verdict"] == "unexpected":
            what = _label(policy, f["attr_id"], f["kind"], reveal=f["kind"] == "username")
            maybe = " It may be someone else with the same name." if f.get("confidence", 1) < 0.75 else ""
            add(f"decide:{f['attr_id']}:{f['host']}", kind="decide", level="normal", order=3,
                title=f"Is your {what} on {f['host']} OK with you?",
                body=f"You have no rule for {f['host']} yet.{maybe}", findings=[f], host=f["host"],
                attr_id=f["attr_id"], ambiguous=f.get("confidence", 1) < 0.75)
    tasks.sort(key=lambda t: (t["order"], -(t.get("chain_breaks") or 0),
                              -max(x["severity"] for x in t["findings"])))
    open_ = [t for t in tasks if not t["state"]]
    return {"open": open_, "closed": [t for t in tasks if t["state"]], "all": tasks}


def greeting(owner: str, n_open: int) -> str:
    h = time.localtime().tm_hour
    part = "Good morning" if h < 12 else ("Good afternoon" if h < 18 else "Good evening")
    first = (owner or "").split()[0] if owner else ""
    who = f", {first}" if first else ""
    if n_open == 0:
        return f"{part}{who}. Nothing needs you today. Everything found is where you said it could be."
    things = "One thing needs" if n_open == 1 else f"{_num(n_open)} things need"
    return f"{part}{who}. {things} you today; everything else is where you said it could be."


def _num(n: int) -> str:
    words = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]
    return (words[n] if n < len(words) else str(n)).capitalize()


# ------------------------------------------------------------------ removal requests

def removal_request(owner: str, host: str, findings: List[Dict[str, Any]], law: str = "gdpr") -> Dict[str, str]:
    urls = list(dict.fromkeys(f["url"] for f in findings))
    kinds = _join([KIND_LABEL.get(f["kind"], f["kind"]) for f in findings])
    today = time.strftime("%d %B %Y")
    if law == "ccpa":
        subject = "Request to delete personal information (CCPA/CPRA)"
        body = (f"To the privacy team at {host},\n\n"
                f"Under the California Consumer Privacy Act, as amended by the CPRA, I request that you delete the "
                f"personal information you hold about me and stop selling or sharing it. This includes my {kinds} "
                f"shown at:\n\n" + "\n".join(f"  {u}" for u in urls) +
                f"\n\nPlease confirm deletion within 45 days, as the Act requires. I am happy to verify my identity "
                f"in a way that does not require sending you more personal data than you already hold.\n\n"
                f"{owner}\n{today}\n")
    else:
        subject = "Erasure request under Article 17 UK/EU GDPR"
        body = (f"To the data protection officer at {host},\n\n"
                f"I am writing to request the erasure of my personal data under Article 17 of the UK/EU General Data "
                f"Protection Regulation. You publish my {kinds} at:\n\n" + "\n".join(f"  {u}" for u in urls) +
                f"\n\nI do not consent to this processing, and I object to it under Article 21. Please erase this "
                f"data, tell any third parties you have shared it with (Article 19), and confirm within one month "
                f"(Article 12(3)).\n\nIf you need to verify my identity, please ask only for what is necessary.\n\n"
                f"{owner}\n{today}\n")
    return {"subject": subject, "body": body}


# ------------------------------------------------------------------ questions

def summarise(run: Dict[str, Any], findings: List[Dict[str, Any]], tasks: Dict[str, Any]) -> str:
    st = run.get("stats") or {}
    vc = st.get("verdicts") or {}
    lines = [f"Latest scan #{run['id']}: {st.get('pages', 0)} pages read.",
             "Verdicts: " + ", ".join(f"{k} {v}" for k, v in vc.items() if v) + ".",
             f"New since previous scan: {st.get('new', 0)}; gone: {st.get('gone', 0)}."]
    for t in tasks["open"][:6]:
        lines.append(f"Task: {t['title']} ({t['body']})")
    for c in (run.get("mosaic") or {}).get("chains", [])[:6]:
        src = "only from places the owner allowed" if c["only_expected"] else "including forbidden or breach sources"
        lines.append(f"Attack chain: {c['title']} ({c['why']}; {src}; break by removing "
                     f"{'/'.join(c['break_by']['kinds'])} from {', '.join(c['break_by']['remove'][:3])}).")
    for f in findings:
        if f.get("confidence", 1) < 0.75 and f["verdict"] != "not_you":
            lines.append(f"Possible namesake: {f['kind']} on {f['host']} (confidence {f['confidence']}).")
    return "\n".join(lines)


def answer_without_ai(q: str, run: Dict[str, Any], findings: List[Dict[str, Any]], tasks: Dict[str, Any]) -> str:
    ql = q.lower()
    st = run.get("stats") or {}
    chains = (run.get("mosaic") or {}).get("chains", [])
    if any(w in ql for w in ("change", "new", "since", "last week", "last time")):
        new = [f for f in findings if f.get("is_new") and f["verdict"] not in ("expected", "not_you")]
        if not new:
            return f"Nothing new needs you since the previous scan. {st.get('gone', 0)} earlier finding(s) are gone."
        return (f"{len(new)} new finding(s) need you: " + "; ".join(f"{f['attr_id']} on {f['host']} ({f['verdict']})"
                                                               for f in new[:6]) + ".")
    if any(w in ql for w in ("chain", "together", "combined", "why", "risk", "fine but")):
        if not chains:
            return "No combination of what was found completes a known attack chain."
        c = next((c for c in chains if c["only_expected"]), chains[0])
        tail = ("Every piece is somewhere you allowed, so there is nothing to remove; be wary of messages that use "
                "these details." if c["only_expected"] else
                f"The quickest fix is removing your {'/'.join(c['break_by']['kinds'])} from "
                f"{', '.join(c['break_by']['remove'][:2])}.")
        return f"{c['title']}: {c['why']}. {tail}"
    if any(w in ql for w in ("me", "namesake", "someone else", "same name")):
        amb = [f for f in findings if f.get("confidence", 1) < 0.75 and f["verdict"] != "not_you"]
        if not amb:
            return "Every match came with other details of yours on the same page, so they look like you."
        return ("These pages only show your name, so they may be about someone else: " +
                ", ".join(f["host"] for f in amb[:5]) +
                ". Open them; if it isn't you, choose “That's not me” on the task.")
    if any(w in ql for w in ("first", "start", "priority", "most important", "what should")):
        if not tasks["open"]:
            return "Nothing is waiting for you."
        t = tasks["open"][0]
        return f"Start with: {t['title']}. {t['body']}"
    return ("I can answer from the scan without AI for questions about what changed, attack chains, namesakes and "
            "what to do first. For free-form questions, install Ollama and turn on the local AI in My rules.")


ASK_PROMPT = """You are the assistant inside reconCTI, a privacy tool that runs on the user's own computer.
Answer the user's question in at most 4 short sentences of plain English, using only the scan summary below.
Do not invent findings. If the summary does not contain the answer, say so.

Scan summary:
{summary}

Question: {question}
Answer:"""
