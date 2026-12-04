"""Watch anything, not only personal data: phrases, patterns and topics.

    keyword   a phrase in any case, with -, _ or spaces between words, a plural "s",
              leetspeak (Bluef1nch, pr0ject) and, for long words, one typo
    pattern   a regular expression, or a shorthand:
                  cidr:203.0.113.0/24          any IPv4 address in that range
                  lookalike:acme-example.com   typo-squat / homoglyph domains of yours
    topic     an anchor term within N words of a near-term, e.g. your company name
              near "dump", "leak", "credentials"; optional `describe:` adds a
              meaning-based match through the built-in local AI (reconcti.brain)
"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable, List, Optional, Tuple

Span = Tuple[int, int]

LEET = {"a": "a4@", "e": "e3", "i": "i1!", "l": "l1", "o": "o0", "s": "s5$", "t": "t7", "g": "g9", "b": "b8"}
LEET_BACK = {"4": "a", "@": "a", "3": "e", "1": "i", "!": "i", "0": "o", "5": "s", "$": "s", "7": "t", "9": "g", "8": "b"}
WORD = re.compile(r"[\w@$!]+", re.UNICODE)
EDGE_L = r"(?<![A-Za-z0-9])"
EDGE_R = r"(?![A-Za-z0-9])"


def _char_class(ch: str) -> str:
    alts = LEET.get(ch.lower())
    if not alts:
        return re.escape(ch)
    return "[" + "".join(re.escape(c) for c in alts) + "]"


def keyword_regex(phrase: str) -> re.Pattern:
    words = [w for w in re.split(r"[\s\-_]+", phrase.strip()) if w]
    body = r"[\s\-_.]*".join("".join(_char_class(c) for c in w) for w in words)
    return re.compile(EDGE_L + body + r"(?:e?s)?" + EDGE_R, re.IGNORECASE)


def unleet(w: str) -> str:
    return "".join(LEET_BACK.get(c, c) for c in w.lower())


def edit1(a: str, b: str) -> bool:
    """True if a and b are within one edit (insert, delete, substitute, adjacent swap)."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if la > lb:
        a, b = b, a
    i = j = 0
    skipped = False
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1
            j += 1
        elif skipped:
            return False
        else:
            skipped = True
            j += 1
    return True


def keyword_typos(phrase: str, text: str) -> Iterable[Span]:
    """Windows of words where each long word is within one edit of the phrase's word."""
    target = [unleet(w) for w in re.split(r"[\s\-_]+", phrase.strip()) if w]
    if not target or not any(len(w) >= 6 for w in target):
        return
    toks = [(m.start(), m.end(), unleet(m.group(0))) for m in WORD.finditer(text)]
    n = len(target)
    for i in range(len(toks) - n + 1):
        ok = True
        exact_all = True
        for k in range(n):
            w, t = toks[i + k][2], target[k]
            w2 = w[:-1] if w.endswith("s") and not t.endswith("s") and len(w) > len(t) else w
            if w2 == t:
                continue
            exact_all = False
            if len(t) < 6 or not edit1(w2, t):
                ok = False
                break
        if ok and not exact_all:
            yield toks[i][0], toks[i + n - 1][1]


# ------------------------------------------------------------------ patterns

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DOMAIN = re.compile(r"(?<![\w.\-@])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w\-])", re.IGNORECASE)
HOMO = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("ı", "i"), ("і", "i"),
        ("о", "o"), ("а", "a"), ("е", "e"), ("с", "c"), ("р", "p")]


def cidr_finder(spec: str):
    net = ipaddress.ip_network(spec, strict=False)

    def find(text: str) -> Iterable[Span]:
        for m in IPV4.finditer(text):
            try:
                if ipaddress.ip_address(m.group(0)) in net:
                    yield m.span()
            except ValueError:
                continue
    return find


def _homo(s: str) -> str:
    s = s.lower()
    for a, b in HOMO:
        s = s.replace(a, b)
    return s


def _split_domain(d: str) -> Tuple[str, str]:
    """('acme-example', 'com') for acme-example.com; ('acme', 'co.uk') for acme.co.uk."""
    parts = d.lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "ac", "org", "gov", "com", "net", "edu"):
        return parts[-3], ".".join(parts[-2:])
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return parts[0], ""


def lookalike_finder(target: str):
    target = target.lower().strip().strip(".")
    t_label, t_tld = _split_domain(target)

    def is_lookalike(d: str) -> bool:
        d = d.lower().strip(".")
        if d == target or d.endswith("." + target):
            return False                      # the real domain or one of its subdomains
        label, tld = _split_domain(d)
        if label == t_label:
            return tld != t_tld               # same name, different TLD
        if len(t_label) >= 4 and edit1(label, t_label):
            return True
        if _homo(label) == _homo(t_label):
            return True
        # combo-squats: acme-example-login.com, secure-acme-example.com
        return len(t_label) >= 5 and t_label in label and label != t_label and \
            bool(re.search(r"(?:^|-)(?:login|secure|account|verify|support|sso|auth|mail)(?:-|$)", label))

    def find(text: str) -> Iterable[Span]:
        from .variants import HOMOGLYPHS
        latin = text.translate(HOMOGLYPHS)          # same length: one character for one
        for m in DOMAIN.finditer(latin):
            d = m.group(0)
            disguised = text[m.start():m.end()] != d   # Cyrillic/Greek letters made it look Latin
            if is_lookalike(d) or (disguised and (d.lower() == target or d.lower().endswith("." + target))):
                yield m.span()
    return find


def regex_finder(rx: str):
    r = re.compile(rx)

    def find(text: str) -> Iterable[Span]:
        for m in r.finditer(text):
            if m.end() > m.start():
                yield m.span()
    return find


def validate_pattern(value: str) -> Optional[str]:
    """Return an error message, or None if the pattern is usable."""
    v = value.strip()
    if v.startswith("regex:"):
        v = v[6:]
    try:
        if v.startswith("cidr:"):
            ipaddress.ip_network(v[5:].strip(), strict=False)
        elif v.startswith("lookalike:"):
            if "." not in v[10:]:
                return "lookalike: needs a domain such as lookalike:example.com"
        else:
            re.compile(v)
    except (ValueError, re.error) as e:
        return str(e)
    return None


def pattern_finder(value: str):
    v = value.strip()
    if v.startswith("cidr:"):
        return cidr_finder(v[5:].strip()), "IP in your range"
    if v.startswith("lookalike:"):
        return lookalike_finder(v[10:].strip()), "look-alike domain"
    if v.startswith("regex:"):
        v = v[6:]
    return regex_finder(v), "pattern"


# ------------------------------------------------------------------ topics

def _term_regex(term: str) -> re.Pattern:
    words = [re.escape(w) for w in term.split()]
    return re.compile(r"(?<![\w])" + r"[\s\-_]+".join(words) + r"(?:e?s)?(?![\w])", re.IGNORECASE)


def topic_finder(anchors: List[str], near: List[str], window: int):
    a_rx = [_term_regex(a) for a in anchors if a.strip()]
    n_rx = [_term_regex(n) for n in near if n.strip()]

    def find(text: str) -> Iterable[Span]:
        if not a_rx or not n_rx:
            return
        starts = [m.start() for m in WORD.finditer(text)]
        if not starts:
            return
        import bisect

        def widx(pos: int) -> int:
            return bisect.bisect_right(starts, pos) - 1
        near_idx = sorted({widx(m.start()) for r in n_rx for m in r.finditer(text)})
        if not near_idx:
            return
        for r in a_rx:
            for m in r.finditer(text):
                i = widx(m.start())
                j = widx(max(m.start(), m.end() - 1))
                k = bisect.bisect_left(near_idx, i - window)
                if k < len(near_idx) and near_idx[k] <= j + window:
                    yield m.span()
    return find
