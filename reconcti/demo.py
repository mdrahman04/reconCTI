"""Self-contained demo and mini-benchmark.

Starts a local web server that impersonates eight kinds of sites (a university staff
page, a personal blog, a paste site, a people-search broker, a forum, a code host,
a news site with a namesake, and a breach market) about one synthetic person,
"Riley Q. Hartwell". Nothing touches the internet: requests for *.test hosts are
routed to the local server. Ground-truth labels let the demo score itself.
"""
from __future__ import annotations

import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse

from requests.adapters import HTTPAdapter

from .context import register_domains
from .policy import policy_from_dict, save_policy

DEMO_POLICY = {
    "owner": "Riley Hartwell",
    "identity": [
        {"id": "name", "kind": "name", "values": ["Riley Q. Hartwell"],
         "expected": ["northbridge-uni.test", "category:academic", "hartwell-demo.test"],
         "forbidden": ["category:paste", "category:breach", "category:data_broker", "onion"]},
        {"id": "work_email", "kind": "email", "values": ["riley.hartwell@northbridge-uni.test"],
         "expected": ["staff.northbridge-uni.test/people/*", "category:academic"],
         "forbidden": ["category:paste", "category:breach", "category:code", "category:data_broker", "onion"]},
        {"id": "personal_email", "kind": "email", "values": ["rqh.1991@mailbox.test"], "forbidden": ["*"]},
        {"id": "mobile", "kind": "phone", "values": ["+44 7700 900456"], "forbidden": ["*"]},
        {"id": "dob", "kind": "dob", "values": ["1991-03-07"], "forbidden": ["*"]},
        {"id": "home", "kind": "address", "values": ["14 Larch Close, Northbridge, NB4 2QT"], "forbidden": ["*"]},
        {"id": "handle", "kind": "username", "values": ["rqhart"],
         "expected": ["category:social", "hartwell-demo.test", "git-demo.test"],
         "forbidden": ["category:paste", "category:breach", "onion"]},
        {"id": "employer", "kind": "employer", "values": ["University of Northbridge"], "expected": ["*"],
         "forbidden": []},
    ],
    "sites": [
        "http://staff.northbridge-uni.test/",
        "http://hartwell-demo.test/",
        "http://pastebin-demo.test/",
        "http://peoplefinder-demo.test/",
        "http://forum-demo.test/",
        "http://git-demo.test/",
        "http://news-demo.test/",
        "http://leakmarket-demo.test/",
        "http://members-demo.test/",
    ],
    "settings": {"depth": 2, "max_pages": 80, "rate_per_host": 0.0, "workers": 6, "discovery": False},
}

# Only hosts with no other give-away are registered; the rest must be recognised from URL and text.
DEMO_CATEGORIES = {
    "academic": ["northbridge-uni.test"],
    "personal_site": ["hartwell-demo.test"],
    "code": ["git-demo.test"],
    "news": ["news-demo.test"],
    "forum": ["members-demo.test"],
}
LOGOUT_HITS: List[str] = []   # the demo checks this stays empty
DEMO_LOGIN = {"username": "riley.demo", "password": "demo-pass-123"}   # fake account on the fake site

COMBO = "\n".join([
    "jsmith88@mailbox.test:qwerty2020", "a.khan@mailbox.test:Football#1", "rqh.1991@mailbox.test:Sunflower!91",
    "lee.w@corp.test:Winter2023", "m.garcia@mailbox.test:passw0rd!", "dk_88@mailbox.test:dragon77",
    "tom.r@uni.test:Liverpool99", "sara.b@mailbox.test:letmein123", "p.osei@corp.test:Accra#2019",
])

SITES: Dict[str, Dict[str, Tuple[str, str]]] = {
    "staff.northbridge-uni.test": {
        "/": ("text/html", '<h1>School of Computing</h1><a href="/people/">Our people</a> <a href="/admin/">Staff intranet</a>'),
        "/people/": ("text/html", '<h1>People</h1><ul><li><a href="/people/riley-hartwell">Dr Riley Hartwell</a></li>'
                                  '<li><a href="/people/sam-okafor">Prof Sam Okafor</a></li></ul>'),
        "/people/riley-hartwell": ("text/html",
            "<h1>Dr Riley Hartwell</h1><p>Senior Lecturer in Cyber Security, University of Northbridge.</p>"
            "<p>Research interests: threat intelligence, privacy engineering.</p>"
            "<p>Email: riley.hartwell@northbridge-uni.test<br>Office: +44 20 7946 0811 · Office hours Tue 2-4pm</p>"),
        "/people/sam-okafor": ("text/html", "<h1>Prof Sam Okafor</h1><p>Head of School.</p>"),
        "/admin/": ("text/html", "<p>Intranet: Riley Hartwell home 14 Larch Close, Northbridge, NB4 2QT</p>"),
        "/robots.txt": ("text/plain", "User-agent: *\nDisallow: /admin/\n"),
    },
    "hartwell-demo.test": {
        "/": ("text/html", '<h1>rqhart · notes</h1><p>About me: I am Riley Hartwell, I teach security at the '
                           'University of Northbridge. Find me as rqhart on most places.</p><a href="/posts/1">Post</a>'),
        "/posts/1": ("text/html", "<h2>Why I stopped reusing passwords</h2><p>— Riley</p>"),
    },
    "pastebin-demo.test": {
        "/": ("text/html", '<a href="/raw/x8Ka">x8Ka</a> <a href="/raw/q1Zz">q1Zz</a>'),
        "/raw/x8Ka": ("text/plain", COMBO),
        "/raw/q1Zz": ("text/plain", "print('hello world')"),
    },
    "peoplefinder-demo.test": {
        "/": ("text/html", '<h1>Find anyone</h1><a href="/person/riley-hartwell">Riley Hartwell</a>'),
        "/person/riley-hartwell": ("text/html",
            "<h1>Riley Q Hartwell, age 34</h1><p>Born March 7, 1991</p>"
            "<p>Current address: 14 Larch Close, Northbridge, NB4 2QT</p><p>Phone: (07700) 900456</p>"
            "<p>Possible relatives: J. Hartwell</p><p>Run a full background check · public records</p>"),
    },
    "forum-demo.test": {
        "/": ("text/html", '<a href="/thread/1832">uni lecturers who post too much</a>'),
        "/thread/1832": ("text/html",
            "<h1>uni lecturers who post too much</h1><p>posted by k1ng · joined 2021 · reputation 12</p>"
            "<p>anyone know rqhart? pretty sure that's Riley Hartwell from the University of Northbridge</p>"
            "<p>reply · quote</p><p>posted by lurker · reply: yeah same handle on the code site</p>"
            '<p>posted by k1ng · found this screenshot:</p><img src="/img/screenshot.png" width="900" height="200" alt="">'),
    },
    "git-demo.test": {
        "/": ("text/html", '<a href="/rqhart/dotfiles">rqhart/dotfiles</a>'),
        "/rqhart/dotfiles": ("text/html", '<a href="/rqhart/dotfiles/blob/main/.env">.env</a>'),
        "/rqhart/dotfiles/blob/main/.env": ("text/plain",
            "SMTP_USER=riley.hartwell@northbridge-uni.test\nSMTP_PASSWORD=Nb-Mail-2024!\nDEBUG=false\n"),
    },
    "news-demo.test": {
        "/": ("text/html", '<a href="/sport/rovers-win">Rovers win</a>'),
        "/sport/rovers-win": ("text/html", "<p>Midfielder Riley Hartwell scored twice as Northbridge Rovers won 3-1.</p>"),
    },
    "leakmarket-demo.test": {
        "/": ("text/html", '<a href="/listing/442">Northbridge staff DB</a>'),
        "/listing/442": ("text/html",
            "<h1>[SELLING] Northbridge University staff database dump</h1><p>Fresh breach data, 4k rows. "
            "Escrow accepted, BTC or Monero only. Sample below:</p><pre>name,email,dob\n"
            "Sam Okafor,sam.okafor@northbridge-uni.test,1975-11-02\n"
            "Riley Hartwell,riley.hartwell@northbridge-uni.test,1991-03-07\n"
            "Ana Ruiz,ana.ruiz@northbridge-uni.test,1988-06-21</pre>"),
    },
}

# Ground truth: (attribute, host, path) -> correct verdict.
TRUTH: Dict[Tuple[str, str], str] = {
    ("name", "staff.northbridge-uni.test/people/riley-hartwell"): "expected",
    ("work_email", "staff.northbridge-uni.test/people/riley-hartwell"): "expected",
    ("employer", "staff.northbridge-uni.test/people/riley-hartwell"): "expected",
    ("name", "staff.northbridge-uni.test/people"): "expected",
    ("name", "hartwell-demo.test"): "expected",
    ("handle", "hartwell-demo.test"): "expected",
    ("employer", "hartwell-demo.test"): "expected",
    ("personal_email", "pastebin-demo.test/raw/x8Ka"): "compromise",
    ("name", "peoplefinder-demo.test/person/riley-hartwell"): "violation",
    ("dob", "peoplefinder-demo.test/person/riley-hartwell"): "violation",
    ("home", "peoplefinder-demo.test/person/riley-hartwell"): "violation",
    ("mobile", "peoplefinder-demo.test/person/riley-hartwell"): "violation",
    ("name", "peoplefinder-demo.test"): "violation",
    ("handle", "forum-demo.test/thread/1832"): "unexpected",
    ("name", "forum-demo.test/thread/1832"): "unexpected",
    ("employer", "forum-demo.test/thread/1832"): "expected",
    ("work_email", "git-demo.test/rqhart/dotfiles/blob/main/.env"): "compromise",
    ("name", "news-demo.test/sport/rovers-win"): "not_you",
    ("name", "leakmarket-demo.test/listing/442"): "compromise",
    ("work_email", "leakmarket-demo.test/listing/442"): "compromise",
    ("dob", "leakmarket-demo.test/listing/442"): "compromise",
    ("handle", "git-demo.test"): "expected",
}
# Acceptable alternatives (a namesake without AI can only be flagged as low-confidence "unexpected").
# Only reachable with the optional features: a members-only page (login) and a screenshot (OCR).
LOGIN_TRUTH = {("mobile", "members-demo.test/members/area"): "violation",
               ("name", "members-demo.test/members/area"): "unexpected",
               ("handle", "members-demo.test/members/area"): "unexpected"}
OCR_TRUTH = {("personal_email", "forum-demo.test/img/screenshot.png"): "violation",
             ("mobile", "forum-demo.test/img/screenshot.png"): "violation",
             ("dob", "forum-demo.test/img/screenshot.png"): "violation"}
ALSO_OK = {("name", "news-demo.test/sport/rovers-win"): {"unexpected"},
           ("name", "peoplefinder-demo.test"): {"unexpected"}}


MEMBERS_PAGE = ("<h1>Members directory</h1><p>Riley Hartwell · rqhart · mobile 07700 900456</p>"
                "<p>Sam Okafor · mobile 07700 900111</p><p><a href='/logout'>Log out</a></p>")
LOGIN_FORM = ("<h1>Log in</h1><form method='post' action='/login'><input type='hidden' name='csrf' value='t0k3n'>"
              "<label>User <input type='text' name='username'></label>"
              "<label>Password <input type='password' name='password'></label><button type='submit'>Log in</button></form>")


def screenshot_png() -> bytes:
    """A 'screenshot' leak: text only an OCR engine can read. Needs Pillow."""
    try:
        import io
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return b""
    img = Image.new("RGB", (900, 200), "white")
    d = ImageDraw.Draw(img)
    font = None
    for path in ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/Library/Fonts/Arial.ttf",
                 "C:/Windows/Fonts/arial.ttf", "/System/Library/Fonts/Supplemental/Arial.ttf"):
        try:
            font = ImageFont.truetype(path, 34)
            break
        except OSError:
            continue
    font = font or ImageFont.load_default()
    d.text((20, 30), "Leaked: rqh.1991@mailbox.test", fill="black", font=font)
    d.text((20, 110), "Phone 07700 900456  DOB 07/03/1991", fill="black", font=font)
    b = io.BytesIO()
    img.save(b, "PNG")
    return b.getvalue()


_PNG = None


class _Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, ctype: str = "text/html", body: bytes = b"", headers: Dict[str, str] = None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _html(self, host: str, body: str) -> bytes:
        return f"<!doctype html><html><head><title>{host}</title></head><body>{body}</body></html>".encode()

    def do_POST(self):  # noqa: N802
        host = (self.headers.get("Host") or "").split(":")[0]
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(x.split("=", 1) for x in self.rfile.read(n).decode().split("&") if "=" in x)
        from urllib.parse import unquote_plus
        form = {k: unquote_plus(v) for k, v in form.items()}
        if host == "members-demo.test" and urlparse(self.path).path == "/login":
            if form.get("username") == DEMO_LOGIN["username"] and form.get("password") == DEMO_LOGIN["password"] \
                    and form.get("csrf") == "t0k3n":
                return self._send(302, headers={"Location": "/members/area", "Set-Cookie": "sid=ok; Path=/"})
            return self._send(200, "text/html; charset=utf-8", self._html(host, "<p>Wrong details</p>" + LOGIN_FORM))
        self._send(404)

    def do_GET(self):  # noqa: N802
        global _PNG
        host = (self.headers.get("Host") or "").split(":")[0]
        path = urlparse(self.path).path
        if host == "members-demo.test":
            authed = "sid=ok" in (self.headers.get("Cookie") or "")
            if path == "/":
                return self._send(200, "text/html; charset=utf-8",
                                  self._html(host, "<h1>Northbridge alumni club</h1><a href='/members/area'>Members</a>"))
            if path == "/login":
                return self._send(200, "text/html; charset=utf-8", self._html(host, LOGIN_FORM))
            if path == "/members/area":
                if not authed:
                    return self._send(302, headers={"Location": "/login"})
                return self._send(200, "text/html; charset=utf-8", self._html(host, MEMBERS_PAGE))
            if path == "/logout":
                LOGOUT_HITS.append(path)
                return self._send(500)   # the crawler must never follow this
            return self._send(404)
        if host == "forum-demo.test" and path == "/img/screenshot.png":
            if _PNG is None:
                _PNG = screenshot_png()
            return self._send(200 if _PNG else 404, "image/png", _PNG or b"")
        site = SITES.get(host, {})
        item = site.get(path) or site.get(path.rstrip("/") or "/")
        if not item:
            self.send_response(404)
            self.end_headers()
            return
        ctype, body = item
        if ctype == "text/html":
            body = f"<!doctype html><html><head><title>{host}</title></head><body>{body}</body></html>"
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class DemoServer:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


class LocalRouter(HTTPAdapter):
    """Route http://<x>.test/... to the local demo server, keeping the original URL and Host."""

    def __init__(self, port: int):
        super().__init__()
        self.port = port

    def send(self, request, **kw):
        orig = request.url
        p = urlparse(orig)
        if (p.hostname or "").endswith(".test"):
            request.headers["Host"] = p.hostname
            request.url = urlunparse(p._replace(scheme="http", netloc=f"127.0.0.1:{self.port}"))
            kw["proxies"] = {}
        resp = super().send(request, **kw)
        resp.url = orig
        request.url = orig
        return resp


def demo_policy(path: Optional[str] = None):
    path = path or os.path.join(tempfile.gettempdir(), "reconcti-demo-policy.yaml")
    p = policy_from_dict(DEMO_POLICY, path=path)
    save_policy(p, path)
    return p


def router_hook(port: int):
    def hook(fetcher):
        fetcher.clear.trust_env = False   # never send demo traffic to a proxy
        fetcher.clear.mount("http://", LocalRouter(port))
    return hook


def demo_ask(prompt: Dict) -> Dict:
    """Non-interactive answers for the demo: log in to the fake members site with its fake account."""
    if prompt.get("type") == "login" and prompt.get("host") == "members-demo.test":
        return {"method": "form", **DEMO_LOGIN}
    return {"method": "skip"}


def score(findings: List[Dict], with_login: bool = False, with_ocr: bool = False) -> Dict:
    """Compare verdicts with ground truth. Returns accuracy and the old-v1 alert count for contrast."""
    truth = dict(TRUTH)
    if with_login:
        truth.update(LOGIN_TRUTH)
    if with_ocr:
        truth.update(OCR_TRUTH)
    rows = []
    hit_keys = set()
    for f in findings:
        p = urlparse(f["url"])
        key = (f["attr_id"], ((p.hostname or "") + p.path).rstrip("/"))
        t = truth.get(key)
        if t is None:
            continue
        hit_keys.add(key)
        ok = f["verdict"] == t or f["verdict"] in ALSO_OK.get(key, set())
        rows.append({"attr": key[0], "where": key[1], "truth": t, "got": f["verdict"], "ok": ok})
    missed = [k for k in truth if k not in hit_keys]
    correct = sum(r["ok"] for r in rows)
    v1_alerts = len(findings)  # v1 reports every match as "leaked"
    v2_alerts = sum(1 for f in findings if f["verdict"] in ("compromise", "violation", "unexpected"))
    return {"labelled": len(truth), "judged": len(rows), "correct": correct, "missed": missed, "rows": rows,
            "v1_alerts": v1_alerts, "v2_alerts": v2_alerts,
            "expected_silenced": sum(1 for f in findings if f["verdict"] == "expected")}


def setup():
    register_domains(DEMO_CATEGORIES)
