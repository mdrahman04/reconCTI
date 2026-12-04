"""Printable black-and-white PDF reports.

    scan_pdf(store, run_id)    exposure report for one scan: the sites where data that needs attention was
                               found (not every hit), the MITRE ATT&CK techniques it enables, and a
                               mitigation plan (written by a local Ollama model when one is available,
                               otherwise built from reconCTI's own guidance, and labelled as such)
    case_pdf(store, case_id)   evidence report for a Recon case: every page where the targets were found,
                               when it was read, the SHA-256 of the server's response, and the text around
                               each target

Uses fpdf2 with the DejaVu fonts shipped in reconcti/data/fonts (so names in any Latin, Greek or
Cyrillic script print correctly). Nothing is sent anywhere: the optional Ollama model runs locally.
"""
from __future__ import annotations

import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import __version__
from .concierge import KIND_LABEL
from .store import Store

FONTS = os.path.join(os.path.dirname(__file__), "data", "fonts")
ACTIONABLE = ("compromise", "violation", "unexpected")
VERDICT_TEXT = {"compromise": "Compromise", "violation": "Policy violation", "unexpected": "Unexpected",
                "expected": "Allowed", "not_you": "Not you"}
VERDICT_MEANING = [
    ("Compromise", "breach-shaped evidence: a combo list or dump, or a secret next to your login."),
    ("Policy violation", "found in a place your rules say it must never appear."),
    ("Unexpected", "no rule covers this place yet; decide whether to allow or forbid it."),
]
KIND_EXTRA = {"keyword": "keyword", "pattern": "pattern", "topic": "topic"}
ATTACK_NOTE = ("MITRE ATT&CK(R) data (c) The MITRE Corporation. This work is reproduced and distributed with the "
               "permission of The MITRE Corporation.")


def available() -> bool:
    try:
        import fpdf  # noqa: F401
        return True
    except ImportError:
        return False


def _utc(ts: Optional[float]) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts)) if ts else "-"


def _short(s: str, n: int) -> str:
    s = re.sub(r"\s+", " ", s or "").strip()
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def _kind(f: Dict[str, Any]) -> str:
    return KIND_LABEL.get(f["kind"], KIND_EXTRA.get(f["kind"], f["kind"]))


# --------------------------------------------------------------------------- document

def _doc(title: str):
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos

    class Doc(FPDF):
        def header(self):
            self.set_font("mono", "", 8)
            self.set_text_color(0)
            self.cell(0, 5, "reconCTI", new_x=XPos.LMARGIN)
            self.set_font("serif", "", 8)
            self.cell(0, 5, title, align="R", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            self.set_draw_color(0)
            self.set_line_width(0.3)
            self.line(self.l_margin, self.get_y() + 1, self.w - self.r_margin, self.get_y() + 1)
            self.ln(6)

        def footer(self):
            self.set_y(-14)
            self.set_draw_color(0)
            self.set_line_width(0.2)
            self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
            self.ln(1.5)
            self.set_font("serif", "", 7.5)
            self.cell(0, 5, f"Generated {_utc(time.time())} by reconCTI {__version__}. Keep this report private.",
                      new_x=XPos.LMARGIN)
            self.cell(0, 5, f"Page {self.page_no()} of {{nb}}", align="R")

    pdf = Doc(format="A4", unit="mm")
    pdf.add_font("serif", "", os.path.join(FONTS, "DejaVuSerif.ttf"))
    pdf.add_font("serif", "B", os.path.join(FONTS, "DejaVuSerif-Bold.ttf"))
    pdf.add_font("serif", "I", os.path.join(FONTS, "DejaVuSerif-Italic.ttf"))
    pdf.add_font("mono", "", os.path.join(FONTS, "DejaVuSansMono.ttf"))
    pdf.set_margins(18, 16, 18)
    pdf.set_auto_page_break(True, margin=18)
    pdf.set_title(title)
    pdf.set_creator(f"reconCTI {__version__}")
    pdf.set_text_color(0)
    pdf.add_page()
    return pdf


class Writer:
    """Small helpers over fpdf2 so the two reports read as plain lists of headings, text and tables."""

    def __init__(self, pdf):
        from fpdf.enums import XPos, YPos
        self.pdf = pdf
        self.nl = dict(new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")

    def title(self, text: str, sub: str = "") -> None:
        p = self.pdf
        p.set_font("serif", "B", 20)
        p.multi_cell(0, 9, text, **self.nl)
        if sub:
            p.set_font("serif", "", 11)
            p.multi_cell(0, 6, sub, **self.nl)
        p.ln(3)

    def h1(self, text: str) -> None:
        p = self.pdf
        if p.get_y() > p.h - 50:
            p.add_page()
        p.ln(4)
        p.set_font("serif", "B", 14)
        p.multi_cell(0, 7, text, **self.nl)
        y = p.get_y()
        p.set_line_width(0.4)
        p.line(p.l_margin, y, p.w - p.r_margin, y)
        p.ln(3)

    def h2(self, text: str, right: str = "") -> None:
        p = self.pdf
        if p.get_y() > p.h - 55:
            p.add_page()
        p.ln(2)
        p.set_font("serif", "B", 11)
        p.multi_cell(0, 6, text + (f"   ({right})" if right else ""), **self.nl)
        p.ln(0.5)

    def text(self, text: str, size: float = 9.5, style: str = "", h: float = 4.8) -> None:
        p = self.pdf
        p.set_font("serif", style, size)
        p.multi_cell(0, h, text, **self.nl)
        p.ln(1)

    def mono(self, text: str, size: float = 8) -> None:
        p = self.pdf
        p.set_font("mono", "", size)
        p.multi_cell(0, 4, text, **self.nl)

    def bullets(self, items: Sequence[str], numbered: bool = False, size: float = 9.5) -> None:
        p = self.pdf
        p.set_font("serif", "", size)
        for i, it in enumerate(items, 1):
            mark = f"{i}." if numbered else "-"
            p.cell(7, 4.8, mark, align="L")
            p.multi_cell(0, 4.8, it, **self.nl)
            p.ln(0.6)
        p.ln(1)

    def table(self, head: Sequence[str], rows: Sequence[Sequence[str]], widths: Sequence[float],
              size: float = 8.5, mono_cols: Sequence[int] = ()) -> None:
        from fpdf.fonts import FontFace
        p = self.pdf
        p.set_font("serif", "", size)
        p.set_line_width(0.15)
        with p.table(col_widths=widths, text_align="LEFT", line_height=4.2, padding=(1.2, 1.5),
                     borders_layout="HORIZONTAL_LINES", first_row_as_headings=bool(head),
                     headings_style=FontFace(family="serif", emphasis="BOLD"), width=p.epw) as t:
            if head:
                r = t.row()
                for h in head:
                    r.cell(h)
            for row in rows:
                r = t.row()
                for i, v in enumerate(row):
                    if i in mono_cols:
                        r.cell(str(v), style=FontFace(family="mono", size_pt=size - 1))
                    else:
                        r.cell(str(v))
        p.ln(2)

    def pairs(self, rows: Sequence[Tuple[str, str]]) -> None:
        p = self.pdf
        for k, v in rows:
            p.set_font("serif", "B", 9.5)
            p.cell(48, 5, k)
            p.set_font("serif", "", 9.5)
            p.multi_cell(0, 5, v, **self.nl)
        p.ln(2)


# --------------------------------------------------------------------------- scan report

def _sites(findings: List[Dict[str, Any]]) -> List[Tuple[str, List[Dict[str, Any]]]]:
    order = {v: i for i, v in enumerate(ACTIONABLE)}
    by: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        by.setdefault(f["host"], []).append(f)
    for fs in by.values():
        fs.sort(key=lambda f: (order[f["verdict"]], -(f.get("severity") or 0)))
    return sorted(by.items(), key=lambda kv: (order[kv[1][0]["verdict"]], -max(f.get("severity") or 0 for f in kv[1]),
                                              kv[0]))


def _techniques(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        for t in f.get("techniques") or []:
            d = out.setdefault(t["id"], dict(t, sites=set(), kinds=set()))
            d["sites"].add(f["host"])
            d["kinds"].add(_kind(f))
    return sorted(out.values(), key=lambda t: (-len(t["sites"]), t["id"]))


def template_plan(run: Dict[str, Any], act: List[Dict[str, Any]]) -> List[str]:
    """A prioritised plan built from reconCTI's own rules (used when no local language model is available)."""
    steps: List[str] = []
    kinds = {f["kind"] for f in act}
    comp = [f for f in act if f["verdict"] == "compromise"]
    viol = sorted({f["host"] for f in act if f["verdict"] == "violation"})
    unex = sorted({f["host"] for f in act if f["verdict"] == "unexpected"})
    if comp:
        logins = sorted({_kind(f) for f in comp if f["kind"] in ("email", "username", "password")})
        steps.append("Treat the data under 'Compromise' as known to attackers. "
                     + ("Change the password of every account that uses the exposed " + " and ".join(logins)
                        + ", starting with email and banking, and turn on app- or key-based MFA " if logins else "")
                     + "(counters T1078 Valid Accounts and T1110.004 Credential Stuffing).")
    if viol:
        steps.append(f"Ask the {len(viol)} site(s) where your rules say the data must never appear to remove it: "
                     f"{', '.join(viol[:6])}{' and others' if len(viol) > 6 else ''}. Data brokers must act on an "
                     "erasure request (UK/EU GDPR Art. 17; California CCPA).")
    if unex:
        steps.append(f"Review the {len(unex)} unexpected place(s) ({', '.join(unex[:5])}"
                     f"{', ...' if len(unex) > 5 else ''}). For each one, allow it in My rules or mark it "
                     "forbidden and request removal, so the next scan judges it automatically.")
    chains = [c for c in ((run.get("mosaic") or {}).get("chains") or []) if not c.get("only_expected")]
    for c in chains[:2]:
        br = c["break_by"]
        tids = ", ".join(t["id"] for t in c.get("techniques") or [])
        steps.append(f"Break the '{c['title']}' chain by removing your {'/'.join(br['kinds'])} from "
                     f"{len(br['remove'])} place(s){f' (counters {tids})' if tids else ''}.")
    if "phone" in kinds:
        steps.append("Ask your mobile carrier for a SIM-swap / port-out PIN, and never confirm codes to callers "
                     "(counters T1598.004 Spearphishing Voice).")
    if kinds & {"dob", "address", "national_id", "passport"}:
        steps.append("Consider a credit freeze or fraud alert with the credit reference agencies.")
    if kinds & {"card", "bank_account"}:
        steps.append("Call your bank and ask for the exposed card or account to be replaced.")
    if kinds & {"email", "phone", "employer", "name"}:
        steps.append("Expect targeted emails and calls that use these details; verify any unexpected request "
                     "through a channel you already trust (counters T1566 Phishing and T1598 Phishing for "
                     "Information).")
    if kinds & {"pattern", "keyword", "topic"}:
        steps.append("Rotate any key, token or credential that matched a watched pattern, and remove it from the "
                     "repository or page history (counters T1552 Unsecured Credentials).")
    steps.append("Run reconCTI again after the removals, or keep 'reconcti watch' running, to confirm the data is "
                 "gone: findings that disappear are listed as gone in the next run.")
    return steps


AI_PROMPT = """You are a security adviser writing the mitigation section of a personal exposure report.
Using ONLY the facts below, write a prioritised mitigation plan of 4 to 8 numbered steps.
Each step is one or two plain sentences, starts with a verb, and ends with the MITRE ATT&CK technique IDs
it counters in brackets. No markdown, no headings, no introduction, no closing remarks.

Facts:
{facts}
"""


def ai_plan(run: Dict[str, Any], act: List[Dict[str, Any]], techs: List[Dict[str, Any]], ai) -> Optional[List[str]]:
    """Ask a local Ollama model for a plan. Values are never sent: only kinds, sites and verdicts."""
    if ai is None or not getattr(ai, "available", False):
        return None
    facts = []
    for host, fs in _sites(act)[:15]:
        facts.append(f"- {host} ({', '.join(fs[0].get('categories') or ['other'])}): "
                     + "; ".join(sorted({f'{VERDICT_TEXT[f["verdict"]].lower()} {_kind(f)}' for f in fs})))
    for c in ((run.get("mosaic") or {}).get("chains") or [])[:4]:
        facts.append(f"- complete attack chain: {c['title']} ({c['why']}); break by removing "
                     f"{'/'.join(c['break_by']['kinds'])}")
    facts.append("- ATT&CK techniques: " + ", ".join(f"{t['id']} {t['name']}" for t in techs[:10]))
    out = ai.text(AI_PROMPT.format(facts="\n".join(facts)), timeout=180)
    if not out:
        return None
    steps = []
    for line in out.splitlines():
        line = re.sub(r"[*#`_]+", "", line).strip()
        m = re.match(r"^\d+[.)]\s*(.+)", line)
        if m:
            steps.append(m.group(1).strip())
        elif steps and line:
            steps[-1] += " " + line
    return steps if len(steps) >= 2 else None


def scan_pdf(store: Store, run_id: int, ai=None, max_sites: int = 30, per_site: int = 6,
             log: Callable[[str], None] = lambda m: None) -> bytes:
    from .report import run_bundle
    b = run_bundle(store, run_id)
    run, findings = b["run"], b["findings"]
    st = run.get("stats") or {}
    vc = st.get("verdicts") or {}
    act = [f for f in findings if f["verdict"] in ACTIONABLE]
    sites = _sites(act)
    techs = _techniques(act)
    pdf = _doc(f"Exposure report, run #{run_id}")
    w = Writer(pdf)
    w.title("Exposure report", f"{run['owner']} (profile: {run['profile']}), scan #{run_id}")
    mosaic = run.get("mosaic") or {}
    w.pairs([
        ("Scan started", _utc(run.get("started"))),
        ("Scan finished", f"{_utc(run.get('finished'))} ({run.get('status')})"),
        ("Pages read", str(st.get("pages", 0))),
        ("Needs attention", f"{len(act)} finding(s) on {len(sites)} site(s): {vc.get('compromise', 0)} compromise, "
                            f"{vc.get('violation', 0)} policy violation, {vc.get('unexpected', 0)} unexpected"),
        ("Left out", f"{vc.get('expected', 0)} in places you allowed, {vc.get('not_you', 0)} judged not about you"),
        ("New since last scan", str(st.get("new", 0)) + (f"; {st['gone']} gone" if st.get("gone") else "")),
        ("Mosaic risk", f"{mosaic.get('score', 0)}/100 from {len(mosaic.get('chains') or [])} complete attack chain(s)"),
        ("ATT&CK data", run.get("attack") or "-"),
    ])

    w.h1("1. Sites with potential threat data")
    if not sites:
        w.text("Nothing in this scan needs attention: every finding was in a place you allowed, or about "
               "someone else.")
    else:
        w.text("Only findings that need attention are listed. Values are masked; the full record is in the "
               "app's Findings page. What the verdicts mean:", size=9)
        w.bullets([f"{a}: {b_}" for a, b_ in VERDICT_MEANING], size=9)
        for i, (host, fs) in enumerate(sites[:max_sites], 1):
            cats = ", ".join(c for c in (fs[0].get("categories") or []) if c != "other") or "uncategorised"
            w.h2(f"1.{i}  {host}", cats)
            rows = []
            for f in fs[:per_site]:
                why = (f.get("reasons") or [""])[0].strip()
                if why and why[-1] not in ".!?)":
                    why += "."
                near = [a.get("masked") for a in (f.get("associated") or []) if a.get("masked")]
                if near:
                    why += f" Next to it: {', '.join(near[:3])}."
                rows.append([VERDICT_TEXT[f["verdict"]], f"{_kind(f)} ({f['attr_id']})",
                             _short(f["url"], 140), _short(why, 220)])
            w.table(["Verdict", "Data", "Page", "Why"], rows, (24, 30, 58, 62), mono_cols=(2,))
            if len(fs) > per_site:
                w.text(f"and {len(fs) - per_site} more finding(s) on this site.", size=8.5, style="I")
        if len(sites) > max_sites:
            w.text(f"{len(sites) - max_sites} more site(s) are listed in the app.", style="I")

    w.h1("2. MITRE ATT&CK")
    if techs:
        w.text("Enterprise ATT&CK techniques an attacker could use with the data above (reconnaissance and what "
               "follows it):", size=9)
        w.table(["ID", "Technique", "Tactic", "Sites", "Data"],
                [[t["id"], (f"{t['parent']}: " if t.get("parent") else "") + (t.get("name") or ""),
                  ", ".join(t.get("tactics") or []), str(len(t["sites"])), ", ".join(sorted(t["kinds"]))]
                 for t in techs[:20]], (21, 56, 41, 12, 44), mono_cols=(0,))
    else:
        w.text("No techniques apply: nothing needs attention.")
    chains = mosaic.get("chains") or []
    if chains:
        w.h2("Attack chains that are complete")
        w.text("Pieces that are harmless alone can be combined. Each chain below can be built from what was "
               "found, including places you allowed.", size=9)
        rows = []
        for c in chains[:8]:
            br = c["break_by"]
            rows.append([c["title"] + (" (allowed places only)" if c.get("only_expected") else ""),
                         ", ".join(t["id"] for t in c.get("techniques") or []),
                         f"remove {'/'.join(br['kinds'])} from {len(br['remove'])} place(s)"])
        w.table(["Chain", "Techniques", "Cheapest way to break it"], rows, (78, 32, 64))

    w.h1("3. Mitigations")
    plan = ai_plan(run, act, techs, ai) if act else None
    if plan:
        model = getattr(ai, "model", "local model")
        w.h2("Mitigation plan", f"written by a local AI model, {model}; check it before acting")
    else:
        plan = template_plan(run, act) if act else ["No action needed. Keep scanning regularly."]
        w.h2("Mitigation plan", "from reconCTI's built-in guidance")
    w.bullets(plan, numbered=True)
    acts: Dict[str, set] = {}
    for f in act:
        for a in f.get("actions") or []:
            acts.setdefault(a, set()).add(f["host"])
    if acts:
        w.h2("Actions for specific sites")
        w.bullets([f"{a} ({len(h)} site{'s' if len(h) != 1 else ''})"
                   for a, h in sorted(acts.items(), key=lambda kv: -len(kv[1]))[:12]], size=9)
    mits: Dict[str, set] = {}
    for t in techs:
        for m in t.get("mitigations") or []:
            mits.setdefault(m, set()).add(t["id"])
    if mits:
        w.h2("ATT&CK mitigations for these techniques")
        w.table(["Mitigation", "Counters"], [[m, ", ".join(sorted(ts))]
                                             for m, ts in sorted(mits.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:14]],
                (90, 84))

    w.h1("About this report")
    w.text("reconCTI judges each place your data appears against the rules you wrote: where it is expected, and "
           "where it must never be. It reads public pages (and pages you chose to log in to, read-only), "
           "respects robots.txt and rate limits, and keeps everything on your computer. A finding is evidence "
           "to check, not proof: a name alone may belong to someone else.", size=9)
    w.text(ATTACK_NOTE, size=7.5, style="I")
    return bytes(pdf.output())


# --------------------------------------------------------------------------- recon report

def case_pdf(store: Store, case_id: int, max_pages: int = 200) -> bytes:
    from .recon import GROUPS, bundle
    b = bundle(store, case_id)
    case, ev, sites = b["case"], b["evidence"], b["sites"]
    st = case.get("stats") or {}
    t = case.get("targets") or {}
    pdf = _doc(f"Recon evidence, case #{case_id}")
    w = Writer(pdf)
    w.title("Recon evidence report", f"{case['title']}, case #{case_id}")
    strong = sum(1 for e in ev if e["n_targets"] >= 2)
    w.pairs([
        ("Started", _utc(case.get("started"))),
        ("Finished", f"{_utc(case.get('finished'))} ({case.get('status')})"),
        ("Pages read", str(st.get("pages", 0))),
        ("Pages with targets", f"{len(ev)} on {len(sites)} site(s); {strong} show two or more targets together"),
        ("Search", f"{(st.get('search') or {}).get('queries', 0)} queries" if st.get("search") else "not used "
                   "(start pages only)"),
    ])
    if t.get("goal"):
        w.text("Looking for: " + t["goal"], style="I")

    w.h1("1. Targets")
    found = st.get("targets_found") or {}
    rows = []
    for f, label, _k, prefix in GROUPS:
        for i, v in enumerate(t.get(f) or [], 1):
            rows.append([label, v, str(found.get(f"{prefix}{i}", 0))])
    w.table(["Type", "Value", "Pages"], rows, (32, 120, 22))
    if t.get("sites"):
        w.text("Start pages: " + ", ".join(t["sites"]), size=8.5)

    w.h1("2. Evidence by site")
    w.text("Pages that show two or more of the targets together come first. A page that shows one name only "
           "may be about someone else with the same name. Times are when reconCTI read the page; the SHA-256 is "
           "of exactly what the server sent, so a saved copy can be checked later.", size=9)
    n = 0
    for i, (host, evs) in enumerate(sites, 1):
        if n >= max_pages:
            break
        cat = evs[0].get("category") or "other"
        w.h2(f"2.{i}  {host}", f"{cat}; {len(evs)} page(s)")
        for e in evs:
            if n >= max_pages:
                break
            n += 1
            pdf.set_font("serif", "B", 9.5)
            pdf.multi_cell(0, 4.8, _short(e.get("title") or "(no title)", 160), **w.nl)
            w.mono(e["url"], size=7.5)
            pdf.set_font("serif", "", 8.5)
            meta = f"Read {_utc(e['fetched'])}"
            if e.get("last_modified"):
                meta += f"; server says last modified {e['last_modified']}"
            if e.get("source"):
                meta += f"; {e['source']}"
            pdf.multi_cell(0, 4.3, meta, **w.nl)
            if e.get("sha256"):
                w.mono("SHA-256 " + e["sha256"], size=7)
            names = [f"{m.get('value', m['target'])} ({m.get('label', '')}, x{m.get('count', 1)})" for m in e["matched"]]
            pdf.set_font("serif", "B", 8.5)
            pdf.multi_cell(0, 4.3, f"Targets on this page ({len(names)}): " + "; ".join(names), **w.nl)
            pdf.set_font("serif", "I", 8.5)
            for x in e.get("excerpts") or []:
                pdf.set_x(pdf.l_margin + 4)
                pdf.multi_cell(pdf.epw - 4, 4.2, "\u201c" + _short(x, 420) + "\u201d", **w.nl)
            pdf.ln(2.5)
    if len(ev) > n:
        w.text(f"{len(ev) - n} more page(s) are in the evidence pack (JSON and text copies).", style="I")
    missing = st.get("targets_missing") or []
    if missing:
        w.h1("3. Targets not found")
        w.text("No page read in this case showed: " + ", ".join(missing) + ".")
    w.h1("How this evidence was collected")
    how = "searched the web, followed the best leads and" if st.get("search") else "started from the pages given and"
    w.text(f"reconCTI {how} read public pages only. It respected robots.txt and per-site rate "
           "limits, did not log in, post, download files or visit .onion sites, and made no judgement about the "
           "people named. Each page's text was kept as read, with the time (UTC) and a SHA-256 of the server's "
           "response. The evidence pack (from the app, or 'reconcti case {case_id} --zip FILE') holds those copies "
           "and their checksums.".format(case_id=case_id), size=9)
    w.text(b["lawful_use"], size=8.5, style="I")
    return bytes(pdf.output())


def write(path: str, data: bytes) -> str:
    with open(path, "wb") as f:
        f.write(data)
    return path
