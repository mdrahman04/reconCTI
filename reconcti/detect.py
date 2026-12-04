"""Find watched values in page text, plus nearby unlisted PII and credential signals."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .policy import Policy
from .variants import PHONE_CANDIDATE, Pattern, digits, fold, normalise, patterns_for

NEAR = 300  # characters around a watched hit that count as "next to it"


@dataclass
class Hit:
    attr_id: str
    kind: str
    value: str          # the policy value this hit belongs to
    variant: str
    confidence: float
    start: int
    end: int
    text: str           # matched text as it appears on the page


@dataclass
class Associated:
    kind: str
    masked: str
    reason: str


@dataclass
class PageScan:
    hits: List[Hit] = field(default_factory=list)
    associated: List[Associated] = field(default_factory=list)
    credential_lines: int = 0       # lines pairing a watched email/username with a secret
    hash_near: bool = False


def with_link_paths(text: str, links) -> str:
    """Append the paths of the page's links, so handles in them (/u/jdoe/, /@jdoe) are seen.
    Only username hits may come from this tail (see Detector.scan_page)."""
    from urllib.parse import unquote, urlparse
    paths = sorted({unquote(urlparse(l).path) for l in links or () if urlparse(l).path not in ("", "/")})
    return text + "\n\n[links] " + " ".join(paths) if paths else text


class Detector:
    def __init__(self, policy: Policy):
        self.policy = policy
        self.compiled: List[Tuple[str, str, str, Pattern]] = []
        for a in policy.attributes:
            for v in a.values:
                fv = v if a.kind == "pattern" else fold(v)
                for p in patterns_for(a.kind, fv, a.fuzzy, a):
                    self.compiled.append((a.id, a.kind, v, p))
        self._own_digits = {digits(v) for a in policy.attributes for v in a.values if a.kind in ("phone", "card")}
        self._own_emails = {v.lower() for a in policy.attributes for v in a.values if a.kind == "email"}

    # -- OCR often loses or invents spaces ("Dateofbirth:April26,1988"): match ignoring them
    def _ocr_forms(self) -> List[Tuple[str, str, str, str]]:
        if getattr(self, "_ocrf", None) is not None:
            return self._ocrf
        from datetime import datetime
        out = []
        for a in self.policy.attributes:
            if a.kind not in ("name", "address", "dob", "email", "employer", "keyword", "username", "other"):
                continue
            for v in a.values:
                forms = {v}
                if a.kind == "name":
                    t = v.split()
                    if len(t) > 2:
                        forms.add(f"{t[0]} {t[-1]}")
                elif a.kind == "address":
                    forms.add(v.split(",")[0])
                elif a.kind == "dob":
                    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d.%m.%Y", "%d %B %Y", "%B %d, %Y"):
                        try:
                            dt = datetime.strptime(v.strip(), fmt)
                        except ValueError:
                            continue
                        d, mo = dt.day, dt.strftime("%B")
                        forms |= {f"{d} {mo} {dt.year}", f"{mo} {d} {dt.year}", f"{dt.day:02d} {mo} {dt.year}",
                                  f"{mo} {dt.day:02d} {dt.year}", dt.strftime("%d%m%Y"), dt.strftime("%Y%m%d"),
                                  f"{d} {mo[:3]} {dt.year}", f"{mo[:3]} {d} {dt.year}"}
                        break
                for f in forms:
                    c = "".join(ch for ch in fold(f).lower() if ch.isalnum())
                    if len(c) >= 8:
                        out.append((a.id, a.kind, v, c))
        self._ocrf = out
        return out

    def _ocr_hits(self, text: str, res: PageScan) -> None:
        have = {h.attr_id for h in res.hits}
        folded, imap = normalise(text)
        keep, idx = [], []
        for i, ch in enumerate(folded):
            if ch.isalnum():
                keep.append(ch.lower())
                idx.append(imap[i] if imap is not None else i)
        comp = "".join(keep)
        for attr_id, kind, value, c in self._ocr_forms():
            if attr_id in have:
                continue
            j = comp.find(c)
            if j < 0:
                continue
            s, e = idx[j], idx[j + len(c) - 1] + 1
            res.hits.append(Hit(attr_id, kind, value, "image text, spacing ignored", 0.8, s, e, text[s:e]))
            have.add(attr_id)

    def scan_page(self, text: str, links=(), ocr: bool = False) -> Tuple[PageScan, str]:
        """Scan a page's text plus its link paths (for handles). Returns the scan and the text it used."""
        body = with_link_paths(text, links) if links and any(a.kind == "username" for a in self.policy.attributes) \
            else text
        res = self.scan(body, ocr=ocr)
        if len(body) > len(text):
            res.hits = [h for h in res.hits if h.start < len(text) or h.kind == "username"]
        return res, body

    def scan(self, text: str, ocr: bool = False) -> PageScan:
        res = PageScan()
        taken: List[Tuple[int, int, str]] = []
        folded, imap = normalise(text)
        raw, rmap = normalise(text, letters=False) if any(k == "pattern" for _, k, _, _ in self.compiled) else (text, None)
        for attr_id, kind, value, pat in self.compiled:
            m = rmap if kind == "pattern" else imap
            for s, e in pat.spans(raw if kind == "pattern" else folded):
                if m is not None:
                    s, e = m[s], m[e - 1] + 1
                # keep the strongest variant for overlapping spans of the same attribute
                if any(a == attr_id and not (e <= ts or s >= te) for ts, te, a in taken):
                    continue
                taken.append((s, e, attr_id))
                res.hits.append(Hit(attr_id, kind, value, pat.label, pat.confidence, s, e, text[s:e]))
                if len([h for h in res.hits if h.attr_id == attr_id]) >= 25:
                    break
        if ocr:
            self._ocr_hits(text, res)
        if res.hits:
            self._credentials(text, res)
            self._associated(text, res)
        return res

    # -- breach-shaped evidence: "email:password", "user | hash" lines next to our values
    def _credentials(self, text: str, res: PageScan) -> None:
        ids = [h for h in res.hits if h.kind in ("email", "username")]
        for h in ids:
            ls = text.rfind("\n", 0, h.start) + 1
            le = text.find("\n", h.end)
            line = text[ls: le if le != -1 else len(text)]
            tail = line[h.end - ls:]
            if CRED_AFTER.match(tail) and not tail.strip().startswith(("http", "//")):
                res.credential_lines += 1
            if HASH.search(line):
                res.hash_near = True

    def _associated(self, text: str, res: PageScan) -> None:
        windows = [(max(0, h.start - NEAR), min(len(text), h.end + NEAR)) for h in res.hits]
        seen = set()
        for ws, we in _merge(windows):
            chunk = text[ws:we]
            for m in EMAIL.finditer(chunk):
                v = m.group(0).lower()
                if v not in self._own_emails and ("email", v) not in seen:
                    seen.add(("email", v))
                    res.associated.append(Associated("email", mask(v, "email"), "unlisted email next to your data"))
            for m in PHONE_CANDIDATE.finditer(chunk):
                d = digits(m.group(0))
                if 9 <= len(d) <= 15 and not _looks_like_date_or_year(m.group(0)) \
                        and not any(d.endswith(o[-9:]) for o in self._own_digits if len(o) >= 9) \
                        and ("phone", d) not in seen:
                    seen.add(("phone", d))
                    res.associated.append(Associated("phone", mask(d, "phone"), "unlisted phone number next to your data"))
            for m in CARD.finditer(chunk):
                d = digits(m.group(0))
                if 13 <= len(d) <= 19 and luhn(d) and d not in self._own_digits and ("card", d) not in seen:
                    seen.add(("card", d))
                    res.associated.append(Associated("card", mask(d, "card"), "payment card number next to your data"))
            for m in DOB_HINT.finditer(chunk):
                if ("dob", m.group(0)) not in seen:
                    seen.add(("dob", m.group(0)))
                    res.associated.append(Associated("dob", "date of birth", "a date of birth appears next to your data"))
            for m in PASSWORD_HINT.finditer(chunk):
                if ("password", "x") not in seen:
                    seen.add(("password", "x"))
                    res.associated.append(Associated("password", "******", "a password field appears next to your data"))


def _merge(spans: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for s, e in sorted(spans):
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def _looks_like_date_or_year(s: str) -> bool:
    return bool(re.fullmatch(r"\s*\d{4}\s*[-/.]\s*\d{1,2}\s*[-/.]\s*\d{1,2}\s*", s)) or \
        bool(re.fullmatch(r"\s*\d{1,2}\s*[-/.]\s*\d{1,2}\s*[-/.]\s*\d{4}\s*", s)) or \
        bool(re.fullmatch(r"[\d\s\-]+", s) and re.search(r"(19|20)\d\d\s*[-–]\s*(19|20)\d\d", s))


EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
CARD = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")
HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?![0-9a-fA-F])|\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}")
# the rest of the line is "SEP secret [SEP field ...]" with no free text: a combo-list row
CRED_AFTER = re.compile(r"[ ]?[:;|\t][ ]?\S{4,}(?:[ ]?[:;|\t][ ]?\S+)*\s*$")
DOB_HINT = re.compile(r"(?:d\.?o\.?b\.?|date of birth|born(?: on)?)\s*[:\-]?\s*\S+(?:\s+\S+){0,2}", re.IGNORECASE)
PASSWORD_HINT = re.compile(r"(?:pass(?:word|wd)?|pwd)\s*[:=]\s*\S{3,}", re.IGNORECASE)


def luhn(num: str) -> bool:
    total, alt = 0, False
    for ch in reversed(num):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def mask(value: str, kind: str) -> str:
    v = value.strip()
    if kind == "email" and "@" in v:
        local, dom = v.split("@", 1)
        return f"{local[:1]}***@{dom[:1]}***{dom[dom.rfind('.'):] if '.' in dom else ''}"
    if kind in ("phone", "card", "national_id", "passport", "bank_account"):
        d = digits(v) or v
        return "*" * max(0, len(d) - 3) + d[-3:]
    if kind in ("password",):
        return "******"
    if kind == "dob":
        return "****-**-**"
    if len(v) <= 4:
        return v[:1] + "***"
    return v[:2] + "***" + v[-2:]


SENSITIVE_IN_SNIPPET = ("password", "card", "national_id", "passport", "bank_account", "dob", "phone", "address")


def snippet(text: str, hits: List[Hit], center: Hit, width: int = 160) -> str:
    """A short excerpt around a hit, with highly sensitive values and secrets masked."""
    s = max(0, center.start - width)
    e = min(len(text), center.end + width)
    chunk = text[s:e]
    repl: Dict[str, str] = {}
    for h in hits:
        if h.kind in SENSITIVE_IN_SNIPPET and s <= h.start < e:
            repl[h.text] = mask(h.text, h.kind)
    for k, v in repl.items():
        chunk = chunk.replace(k, v)
    chunk = HASH.sub("<hash>", chunk)
    chunk = re.sub(r"((?:pass(?:word|wd)?|pwd)\s*[:=]\s*)\S{3,}", r"\1******", chunk, flags=re.IGNORECASE)
    # combo-list style "email:secret" / "email | secret"
    chunk = re.sub(r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\s*[:;|]\s*)(\S{4,})",
                   lambda m: m.group(1) + "******" if not m.group(2).startswith(("http", "//")) else m.group(0), chunk)
    chunk = re.sub(r"\s+", " ", chunk).strip()
    return ("…" if s > 0 else "") + chunk + ("…" if e < len(text) else "")
