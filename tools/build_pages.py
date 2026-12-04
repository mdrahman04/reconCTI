"""Build the one-page browser demo for GitHub Pages: docs/index.html.

The page loads Pyodide (Python compiled to WebAssembly) from a CDN and runs reconCTI's
real policy, detection, context, verdict, mosaic, suggestion and graph modules on
sample pages or pasted text. ATT&CK lookups use a bundled subset of techniques.

    python tools/build_pages.py [--repo https://github.com/you/reconCTI]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from reconcti import __version__  # noqa: E402
from reconcti.demo import DEMO_CATEGORIES, DEMO_POLICY, SITES  # noqa: E402
from reconcti.fetch import html_text  # noqa: E402

PKG = os.path.join(ROOT, "reconcti")
MODULES = ["policy.py", "variants.py", "watch.py", "detect.py", "context.py", "engine.py", "mosaic.py", "suggest.py", "graph.py"]

SAMPLES = [
    ("staff.northbridge-uni.test", "/people/riley-hartwell", "University staff profile"),
    ("hartwell-demo.test", "/", "Riley's own blog"),
    ("pastebin-demo.test", "/raw/x8Ka", "Paste with email:password lines"),
    ("peoplefinder-demo.test", "/person/riley-hartwell", "People-search broker profile"),
    ("forum-demo.test", "/thread/1832", "Forum thread naming Riley"),
    ("git-demo.test", "/rqhart/dotfiles/blob/main/.env", "Config file in a public repo"),
    ("news-demo.test", "/sport/rovers-win", "News story about a footballer with the same name"),
    ("leakmarket-demo.test", "/listing/442", "Breach market listing"),
]

STUB_INIT = '"""reconCTI (browser demo build)."""\n__version__ = %r\n'
STUB_STORE = '''import hashlib


def fingerprint(attr_id, url):
    u = url.split("#", 1)[0].rstrip("/").lower()
    return hashlib.sha256(f"{attr_id}|{u}".encode()).hexdigest()[:24]
'''
STUB_ATTACK = '''"""Bundled subset of MITRE ATT&CK (the installed tool loads the full, current knowledge base)."""
import json

_INDEX = json.loads(%r)


class AttackKB:
    def __init__(self, index, origin):
        self.index = index
        self.origin = origin
        self.techniques = index.get("techniques", {})

    def get(self, tid):
        return self.techniques.get(tid)

    def describe(self):
        return f"ATT&CK v{self.index.get('version')} subset ({len(self.techniques)} techniques)"


_KB = AttackKB(_INDEX, "bundled subset")


def kb():
    return _KB


def load(*a, **k):
    return _KB
'''


def read(name: str) -> str:
    with open(os.path.join(PKG, name), encoding="utf-8") as f:
        return f.read()


def attack_subset() -> str:
    with open(os.path.join(PKG, "data", "attack_snapshot.json"), encoding="utf-8") as f:
        snap = json.load(f)
    ids = set()
    for m in ("engine.py", "mosaic.py"):
        ids |= set(re.findall(r"T\d{4}(?:\.\d{3})?", read(m)))
    # parents too, for sub-technique names
    ids |= {i.split(".")[0] for i in ids}
    tech = {}
    for i in sorted(ids):
        t = snap["techniques"].get(i)
        if t:
            t = dict(t)
            t.pop("description", None)
            tech[i] = t
    return json.dumps({"version": snap.get("version"), "techniques": tech}, separators=(",", ":"))


def samples():
    out = []
    for host, path, about in SAMPLES:
        ctype, body = SITES[host][path]
        url = f"http://{host}{path}"
        text = html_text(body, url)[0] if ctype == "text/html" else body
        out.append({"url": url, "about": about, "text": text, "content_type": ctype})
    return out


def policy_yaml() -> str:
    import yaml
    d = {k: v for k, v in DEMO_POLICY.items() if k in ("owner", "identity")}
    return ("# A made-up person. Replace with your own details to try it; nothing leaves this page.\n" +
            yaml.safe_dump(d, sort_keys=False, allow_unicode=True))


def build(repo: str, out: str) -> str:
    sources = {n: read(n) for n in MODULES}
    sources["__init__.py"] = STUB_INIT % __version__
    sources["store.py"] = STUB_STORE
    sources["attack.py"] = STUB_ATTACK % attack_subset()
    with open(os.path.join(ROOT, "tools", "pages", "driver.py"), encoding="utf-8") as f:
        sources["pagesdemo.py"] = f.read()
    bundle = {"version": __version__, "sources": sources, "samples": samples(), "policy": policy_yaml(),
              "categories": DEMO_CATEGORIES}
    with open(os.path.join(ROOT, "tools", "pages", "template.html"), encoding="utf-8") as f:
        html = f.read()
    with open(os.path.join(PKG, "web", "static", "atlas.css"), encoding="utf-8") as f:
        css = f.read()
    data = json.dumps(bundle, separators=(",", ":")).replace("</", "<\\/")
    repo = repo.rstrip("/")
    html = (html.replace("/*__CSS__*/", css)
                .replace("/*__BUNDLE__*/", data)
                .replace("/*__REPO_LINK__*/", f'<a href="{repo}" rel="noreferrer">GitHub</a>' if repo else "")
                .replace("/*__REPO_GIT__*/", (repo + ".git") if repo else "https://github.com/mdrahman04/reconCTI.git"))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        f.write(html)
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default="", help="GitHub repository URL for the install command and header link")
    ap.add_argument("-o", "--out", default=os.path.join(ROOT, "docs", "index.html"))
    a = ap.parse_args()
    p = build(a.repo, a.out)
    print(f"wrote {p} ({os.path.getsize(p) // 1024} KB)")


if __name__ == "__main__":
    main()
