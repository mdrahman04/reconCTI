"""Check a password against Have I Been Pwned's Pwned Passwords with k-anonymity.

Only the first 5 hex characters of the SHA-1 hash are sent; the password never
leaves the machine. The API is free and needs no key.
"""
from __future__ import annotations

import hashlib

import requests

API = "https://api.pwnedpasswords.com/range/"


def pwned_count(password: str, session: requests.Session = None) -> int:
    h = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = h[:5], h[5:]
    s = session or requests.Session()
    r = s.get(API + prefix, headers={"Add-Padding": "true", "User-Agent": "reconCTI/2.1"}, timeout=20)
    r.raise_for_status()
    for line in r.text.splitlines():
        part, _, count = line.partition(":")
        if part.strip() == suffix:
            return int(count.strip() or 0)
    return 0
