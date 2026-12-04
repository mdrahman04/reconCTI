"""Turn each watched value into regex patterns that also catch common variants.

v1 used a plain substring test, so it missed "J. Doe", "jane.doe [at] uni dot ac dot uk",
"07700 900123" for "+44 7700 900123" and dates written another way.
Each pattern carries a confidence: an exact form is 1.0, looser forms are lower.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
import unicodedata
from typing import Callable, Iterable, List, Optional, Tuple

SEP = r"[\s\-\.]*"


@dataclass
class Pattern:
    regex: Optional[re.Pattern]
    label: str           # human description of the variant
    confidence: float
    # optional post-filter on the matched text (e.g. phone digit comparison)
    check: Optional[Callable[[str], bool]] = None
    # alternative to regex: a function yielding (start, end) spans
    finder: Optional[Callable[[str], Iterable[Tuple[int, int]]]] = None

    def spans(self, text: str) -> Iterable[Tuple[int, int]]:
        if self.finder is not None:
            yield from self.finder(text)
            return
        for m in self.regex.finditer(text):
            if self.check and not self.check(m.group(0)):
                continue
            yield m.span()


# letters NFKD does not decompose but people drop all the same (Østergaard -> Ostergaard)
_STROKES = {"ø": "o", "Ø": "O", "ł": "l", "Ł": "L", "đ": "d", "Đ": "D", "ı": "i", "ħ": "h", "Ħ": "H", "ŧ": "t"}


def fold(text: str) -> str:
    """Strip accents but keep every character in place (same length), so spans still line up."""
    out = []
    for ch in text:
        if ord(ch) < 128:
            out.append(ch)
            continue
        if ch in _STROKES:
            out.append(_STROKES[ch])
            continue
        base = unicodedata.normalize("NFKD", ch)
        b = next((c for c in base if not unicodedata.combining(c)), ch)
        out.append(b if len(b) == 1 else ch)
    return "".join(out)


# invisible characters used to break up words (zero-width space/joiners, soft hyphen, BOM, ...)
INVISIBLE = set("\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b\u200c\u200d\u200e\u200f"
                "\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\ufeff")
# Cyrillic / Greek / other letters that look like Latin ones (the usual evasion set)
HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ӏ": "l", "ԛ": "q", "ԝ": "w", "һ": "h", "ɡ": "g", "ν": "v", "ο": "o", "α": "a", "ι": "i",
    "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ε": "e",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H",
    "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2212": "-", "\u00a0": " ", "\u2009": " ",
    "\u202f": " ", "\u2007": " ", "\uff20": "@", "\uff0e": ".",
})


def normalise(text: str, letters: bool = True) -> Tuple[str, Optional[List[int]]]:
    """Remove invisible characters and (with letters=True) fold homoglyphs and accents.

    Returns the clean text and a map from clean offsets to original offsets (None when
    nothing was removed, so offsets are unchanged)."""
    idx: Optional[List[int]] = None
    if any(ch in INVISIBLE for ch in text):
        keep, idx = [], []
        for i, ch in enumerate(text):
            if ch not in INVISIBLE:
                keep.append(ch)
                idx.append(i)
        idx.append(len(text))
        text = "".join(keep)
    if letters:
        text = fold(text.translate(HOMOGLYPHS))
    return text, idx


def _ws(s: str) -> str:
    """Escape a literal, letting any whitespace run match flexibly."""
    parts = [re.escape(p) for p in s.split()]
    return r"\s+".join(parts)


def _bounded(body: str) -> str:
    return r"(?<![\w@])" + body + r"(?![\w@])"


def _compile(body: str) -> re.Pattern:
    return re.compile(_bounded(body), re.IGNORECASE)


# ------------------------------------------------------------------ names

PARTICLES = {"van", "von", "der", "den", "de", "del", "della", "da", "di", "du", "la", "le", "al", "el", "bin",
             "binti", "ibn", "dos", "das", "ter", "ten", "zu", "ni", "nic", "o", "ui", "mac", "ap", "ben", "bat"}


def name_patterns(value: str, fuzzy: bool = True) -> List[Pattern]:
    raw = [t.strip(",") for t in value.split() if t.strip(".,")]
    # keep surname particles with the surname: "Pieter van der Berg" -> last = "van der Berg"
    i = len(raw) - 1
    while i > 1 and raw[i - 1].lower().strip(".") in PARTICLES:
        i -= 1
    tokens = [t.strip(".") for t in raw[:i]] + ([" ".join(raw[i:])] if i < len(raw) else [])
    tokens = [t for t in tokens if t]
    full = r"\s+".join(_ws(t) + (r"\.?" if len(t) == 1 else "") for t in tokens)
    out = [Pattern(_compile(full), "exact name", 1.0)]
    if not fuzzy or len(tokens) < 2:
        return out
    first, last = tokens[0], tokens[-1]
    middles = tokens[1:-1]
    last_rx = _ws(last)
    dot = r"\.?\s*"
    if middles:
        out.append(Pattern(_compile(_ws(f"{first} {last}")), "name without middle", 0.9))
    out.append(Pattern(_compile(last_rx + r",\s*" + re.escape(first)), "Last, First", 0.9))
    if not middles:
        # a middle name or initial the policy does not list: "Maarten Jan de Vries", "Jane A. Doe"
        out.append(Pattern(_compile(re.escape(first) + r"\s+(?-i:[A-Z][a-z'\-]+|[A-Z]\.?)\s+" + last_rx),
                           "with a middle name", 0.85))
        # the same in capitals ("JANE MARIE DOE"): then the whole name must be in capitals, and the
        # middle word must not be a short linking word ("JANE AND DOE")
        out.append(Pattern(_compile("(?-i:" + re.escape(first.upper()) + r"\s+(?!(?:AND|OR|THE|OF|FOR|WITH|BY|TO|IN|"
                                    r"ON|AT|VS|FROM|NOT)\b)[A-Z][A-Z'\-]+\s+" + _ws(last.upper()) + ")"),
                           "with a middle name", 0.85))
    if middles:
        out.append(Pattern(_compile(re.escape(first) + r"\s+" + "".join(re.escape(m[0]) + dot for m in middles)
                                    + last_rx), "first + middle initial + surname", 0.95))
        if all(len(m) == 1 for m in middles):
            # the policy has only the initial ("Aoife S. Ni Bhriain"); the page spells it out ("Aoife Sean ...")
            out.append(Pattern(_compile(re.escape(first) + r"\s+" + r"\s+".join(re.escape(m) + r"[\w'\-]+" for m in middles)
                                        + r"\s+" + last_rx), "middle name spelled out", 0.95))
    out.append(Pattern(_compile(re.escape(first[0]) + dot + "".join(re.escape(m[0]) + dot for m in middles)
                                + last_rx), "initial + surname", 0.55))
    out.append(Pattern(_compile(re.escape(first[0]) + dot + last_rx), "first initial + surname", 0.5))
    return out


# ------------------------------------------------------------------ emails

def email_patterns(value: str) -> List[Pattern]:
    value = value.strip()
    if "@" not in value:
        return [Pattern(_compile(re.escape(value)), "exact", 1.0)]
    local, domain = value.rsplit("@", 1)
    at = r"\s*(?:@|[\[\(\{<]\s*at\s*[\]\)\}>]|\s+at\s+)\s*"
    dot = r"(?:\.|\s*[\[\(\{<]\s*dot\s*[\]\)\}>]\s*|\s+dot\s+)"
    def obf(part: str) -> str:
        return dot.join(re.escape(x) for x in part.split("."))
    return [
        Pattern(_compile(re.escape(local) + "@" + re.escape(domain)), "exact email", 1.0),
        Pattern(_compile(obf(local) + at + obf(domain)), "obfuscated email", 0.9),
    ]


# ------------------------------------------------------------------ phones

PHONE_CANDIDATE = re.compile(r"(?<![\w])\+?\(?\d[\d\s().\-]{6,}\d(?![\w])")


def digits(s: str) -> str:
    return re.sub(r"\D", "", s)


# ITU country calling codes: 1 and 7 are one digit, these are two digits, all others three
_CC2 = {"20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46", "47", "48", "49",
        "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63", "64", "65", "66", "81", "82", "84",
        "86", "90", "91", "92", "93", "94", "95", "98"}


def national_number(num: str) -> str:
    """The number without country code and trunk 0, e.g. +44 7700 900123 -> 7700900123."""
    n = num.strip()
    d = digits(n)
    if n.startswith("+") or n.startswith("00"):
        if n.startswith("00"):
            d = d[2:]
        cc = 1 if d[:1] in ("1", "7") else 2 if d[:2] in _CC2 else 3
        d = d[cc:]
    return d.lstrip("0") or d


def phone_patterns(value: str) -> List[Pattern]:
    nat = national_number(value)
    if len(nat) < 7:
        return [Pattern(_compile(re.escape(value)), "exact", 1.0)]

    def check(text: str) -> bool:
        d = digits(text)
        return len(d) >= len(nat) and d.endswith(nat) and len(d) - len(nat) <= 4
    return [Pattern(PHONE_CANDIDATE, "phone (any format)", 0.95, check)]


# ------------------------------------------------------------------ dates

MONTHS = ["January", "February", "March", "April", "May", "June", "July",
          "August", "September", "October", "November", "December"]


def dob_patterns(value: str) -> List[Pattern]:
    dt = None
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d.%m.%Y", "%d-%m-%Y", "%d %B %Y", "%d %b %Y", "%B %d, %Y"):
        try:
            dt = datetime.strptime(value.strip(), fmt)
            break
        except ValueError:
            continue
    if dt is None:
        return [Pattern(_compile(_ws(value)), "exact", 1.0)]
    d, m, y = dt.day, dt.month, dt.year
    mon, mo3 = MONTHS[m - 1], MONTHS[m - 1][:3]
    dd = rf"0?{d}"
    mm = rf"0?{m}"
    forms = [
        (rf"{y}[-/.]{mm}[-/.]{dd}", 1.0),
        (rf"{dd}[-/.]{mm}[-/.]{y}", 0.95),
        (rf"{mm}[-/.]{dd}[-/.]{y}", 0.8),
        (rf"{dd}(?:st|nd|rd|th)?\s+(?:of\s+)?(?:{mon}|{mo3}\.?)\s*,?\s+{y}", 1.0),
        (rf"(?:{mon}|{mo3}\.?)\s+{dd}(?:st|nd|rd|th)?\s*,?\s+{y}", 1.0),
    ]
    return [Pattern(_compile(f), "date of birth", c) for f, c in forms]


# ------------------------------------------------------------------ ids, cards, misc

def compact_patterns(value: str, label: str) -> List[Pattern]:
    """IDs / card / account numbers: ignore spaces, dashes and dots between characters."""
    chars = [c for c in value if c.isalnum()]
    if len(chars) < 4:
        return [Pattern(_compile(re.escape(value)), label, 1.0)]
    return [Pattern(_compile(SEP.join(re.escape(c) for c in chars)), label, 1.0)]


def username_patterns(value: str) -> List[Pattern]:
    v = value.lstrip("@")
    return [Pattern(re.compile(r"(?<![\w.\-])@?" + re.escape(v) + r"(?![\w\-])", re.IGNORECASE), "username", 1.0)]


def address_patterns(value: str) -> List[Pattern]:
    parts = [p.strip() for p in value.split(",") if p.strip()]
    body = r"[\s,]+".join(_ws(p) for p in parts)
    out = [Pattern(_compile(body), "full address", 1.0)]
    if len(parts) > 1:
        # the street line counts only together with the town or postcode somewhere close by
        rest = []
        for p_ in parts[1:]:
            rest.append(_ws(p_))
            rest += [_ws(w) for w in re.findall(r"[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}|\d{4,6}", p_)]   # postcodes
            rest += [re.escape(w) for w in re.findall(r"[\w'\-]+", p_)
                     if len(w) >= 3 and not any(c.isdigit() for c in w)]                             # town words
        alt = "|".join(sorted(set(rest), key=len, reverse=True))
        street = r"[\W_]*".join(re.escape(w) for w in re.findall(r"\w+", parts[0]))
        out.append(Pattern(_compile(street + r"(?:[^\n]|\n(?!\n)){0,120}?(?:" + alt + ")"), "street with town or postcode", 0.9))
    return out


def text_patterns(value: str) -> List[Pattern]:
    return [Pattern(_compile(_ws(value)), "exact", 1.0)]


def patterns_for(kind: str, value: str, fuzzy: bool = True, attr=None) -> List[Pattern]:
    if kind == "keyword":
        from .watch import keyword_regex, keyword_typos
        out = [Pattern(keyword_regex(value), "phrase", 1.0)]
        if fuzzy and getattr(attr, "typos", False):
            out.append(Pattern(None, "phrase with a typo", 0.75, finder=lambda t, v=value: keyword_typos(v, t)))
        return out
    if kind == "pattern":
        from .watch import pattern_finder
        f, label = pattern_finder(value)
        return [Pattern(None, label, 0.95, finder=f)]
    if kind == "topic":
        from .watch import topic_finder
        near = list(getattr(attr, "near", []) or [])
        window = int(getattr(attr, "window", 25) or 25)
        return [Pattern(None, "topic (term near a signal word)", 0.85, finder=topic_finder([value], near, window))]
    if kind == "name":
        return name_patterns(value, fuzzy)
    if kind == "email":
        return email_patterns(value)
    if kind == "phone":
        return phone_patterns(value)
    if kind == "dob":
        return dob_patterns(value)
    if kind in ("card", "national_id", "passport", "bank_account"):
        return compact_patterns(value, kind)
    if kind == "username":
        return username_patterns(value)
    if kind == "address":
        return address_patterns(value)
    return text_patterns(value)
