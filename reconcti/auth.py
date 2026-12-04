"""Scanning pages that sit behind a login, using the user's OWN access.

Two ways in, chosen by the user when a login wall is met:

* browser (default): a real browser window opens on the login page; the user logs
  in themselves (MFA and CAPTCHAs included) and the tool borrows that session's
  cookies for the rest of the scan. The tool never sees the password.
* form (fallback): the user types a username and password for this run only; the
  tool fills the site's login form once. Works for simple login forms, not MFA.

Nothing is saved: cookies live in memory for the scan and are dropped at the end,
typed credentials are discarded right after the login request.
What reconCTI does NOT do: create accounts, solve or bypass CAPTCHAs, disguise
itself, or submit any form other than the login form. Some platforms forbid
automated access even with your own account; you are warned before each login.
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

LOGIN_PATH = re.compile(r"/(log-?in|sign-?in|signon|auth(?:enticate)?|session/new|account/login|users/sign_in|"
                        r"member\.php\?action=login|ucp\.php\?mode=login)", re.I)
PASSWORD_INPUT = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)
UNSAFE_LINK = re.compile(r"(log-?out|sign-?out|logoff|delete|deactivate|unsubscribe|remove-account|"
                         r"close-account|cancel|/edit\b|/settings\b|/checkout|/buy\b|/purchase)", re.I)
STRICT_TOS = ("linkedin.com", "facebook.com", "instagram.com", "x.com", "twitter.com", "tiktok.com")


def is_login_wall(status: int, requested: str, final: str, html: str, text_len: int) -> bool:
    if status in (401,):
        return True
    moved_to_login = bool(LOGIN_PATH.search(urlparse(final).path + "?" + (urlparse(final).query or ""))) \
        and not LOGIN_PATH.search(urlparse(requested).path)
    has_pw = bool(PASSWORD_INPUT.search(html or ""))
    if moved_to_login and has_pw:
        return True
    if status == 403 and has_pw:
        return True
    # a page that is mostly a login form
    return has_pw and text_len < 1500 and bool(re.search(r"(log ?in|sign ?in|password)", html[:20000], re.I))


def safe_to_follow(url: str) -> bool:
    """Never follow links that could change account state or end the borrowed session."""
    return not UNSAFE_LINK.search(urlparse(url).path + "?" + (urlparse(url).query or ""))


@dataclass
class LoginOutcome:
    ok: bool
    message: str


# ------------------------------------------------------------------ browser login

def browser_login(login_url: str, proxy: Optional[str], wait_done: Callable[[], bool],
                  timeout: int = 300, log=print) -> Optional[Dict[str, Any]]:
    """Open a visible browser on login_url; return {"cookies": [...], "user_agent": str} once the
    user is logged in (they confirm, or the login form disappears), or None."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except ImportError:
        log("[!] browser login needs Playwright: pip install playwright && playwright install chromium")
        return None
    launch: Dict[str, Any] = {"headless": False}
    if proxy and urlparse(login_url).hostname and urlparse(login_url).hostname.endswith(".onion"):
        launch["proxy"] = {"server": proxy.replace("socks5h://", "socks5://")}
    try:
        with sync_playwright() as p:
            b = p.chromium.launch(**launch)
            ctx = b.new_context()
            pg = ctx.new_page()
            pg.goto(login_url, timeout=60000)
            start = time.time()
            seen_form = True
            while time.time() - start < timeout:
                if wait_done():
                    break
                if pg.is_closed():
                    break
                try:
                    has_pw = pg.locator("input[type=password]").count() > 0
                except Exception:
                    has_pw = True
                if seen_form and not has_pw and not LOGIN_PATH.search(urlparse(pg.url).path):
                    time.sleep(2)   # let redirects settle
                    break
                time.sleep(1)
            ua = pg.evaluate("navigator.userAgent") if not pg.is_closed() else None
            cookies = ctx.cookies()
            b.close()
            return {"cookies": cookies, "user_agent": ua}
    except Exception as e:
        log(f"[!] browser login failed: {e.__class__.__name__}: {str(e)[:160]}")
        return None


def apply_cookies(session: requests.Session, cookies: List[Dict[str, Any]]) -> int:
    n = 0
    for c in cookies:
        try:
            session.cookies.set(c["name"], c["value"], domain=c.get("domain"), path=c.get("path", "/"))
            n += 1
        except Exception:
            continue
    return n


# ------------------------------------------------------------------ form login

def form_login(session: requests.Session, login_url: str, username: str, password: str,
               timeout: int = 30) -> LoginOutcome:
    try:
        r = session.get(login_url, timeout=timeout)
    except requests.RequestException as e:
        return LoginOutcome(False, f"could not open the login page ({e.__class__.__name__})")
    soup = BeautifulSoup(r.text, "lxml")
    form = None
    for f in soup.find_all("form"):
        if f.find("input", attrs={"type": re.compile("^password$", re.I)}):
            form = f
            break
    if form is None:
        return LoginOutcome(False, "no login form found on that page; use the browser login instead")
    data: Dict[str, str] = {}
    user_field = pw_field = None
    for inp in form.find_all(["input", "select", "textarea"]):
        name = inp.get("name")
        if not name:
            continue
        typ = (inp.get("type") or "text").lower()
        if typ == "password" and not pw_field:
            pw_field = name
            continue
        if typ in ("checkbox", "radio") and not inp.has_attr("checked"):
            continue
        if typ in ("submit", "button", "image") and data.get("__submit_done"):
            continue
        if typ in ("submit", "button"):
            data["__submit_done"] = "1"
        data[name] = inp.get("value", "")
        if not user_field and typ in ("text", "email") and re.search(r"user|mail|login|name|id", name, re.I):
            user_field = name
    data.pop("__submit_done", None)
    if not user_field:
        cand = form.find("input", attrs={"type": re.compile("^(text|email)$", re.I)})
        user_field = cand.get("name") if cand else None
    if not (user_field and pw_field):
        return LoginOutcome(False, "could not identify the username/password fields; use the browser login")
    data[user_field] = username
    data[pw_field] = password
    action = urljoin(r.url, form.get("action") or r.url)
    method = (form.get("method") or "post").lower()
    try:
        if method == "get":
            return LoginOutcome(False, "login form uses GET (would put the password in a URL); use the browser login")
        resp = session.post(action, data=data, timeout=timeout, allow_redirects=True,
                            headers={"Referer": r.url})
    except requests.RequestException as e:
        return LoginOutcome(False, f"login request failed ({e.__class__.__name__})")
    finally:
        data.clear()
    still_form = bool(PASSWORD_INPUT.search(resp.text)) and \
        (bool(LOGIN_PATH.search(urlparse(resp.url).path)) or resp.url.rstrip("/") == r.url.rstrip("/"))
    if resp.status_code >= 400 or still_form:
        return LoginOutcome(False, "the site did not accept the login (wrong details, MFA or a CAPTCHA); "
                                   "try the browser login")
    return LoginOutcome(True, "logged in")


# ------------------------------------------------------------------ orchestration

class LoginManager:
    """Remembers which hosts are logged in / skipped during one scan and asks the user when needed.

    ``ask`` receives a prompt dict and returns the user's answer dict:
        {"type": "login", "host", "url", "strict_tos": bool}
            -> {"method": "browser"} | {"method": "form", "username", "password"} | {"method": "skip"}
    """

    def __init__(self, fetcher, ask: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]], log=print,
                 timeout: int = 300, browser_done: Optional[Callable[[], bool]] = None):
        self.f = fetcher
        self.ask = ask
        self.log = log
        self.timeout = timeout
        self.browser_done = browser_done or (lambda: False)
        self.logged_in: Dict[str, str] = {}
        self.skipped: set = set()
        self.walls: Dict[str, str] = {}      # host -> first walled URL
        self._lock = threading.Lock()

    def note_wall(self, host: str, url: str) -> None:
        with self._lock:
            if host not in self.logged_in and host not in self.skipped:
                self.walls.setdefault(host, url)

    def pending(self) -> Dict[str, str]:
        return {h: u for h, u in self.walls.items() if h not in self.logged_in and h not in self.skipped}

    def login(self, host: str, url: str, method_hint: Optional[str] = None) -> bool:
        if host in self.logged_in:
            return True
        if host in self.skipped or self.ask is None:
            return False
        strict = any(host == d or host.endswith("." + d) for d in STRICT_TOS)
        ans = self.ask({"type": "login", "host": host, "url": url, "strict_tos": strict,
                        "suggested": method_hint or "browser"}) or {"method": "skip"}
        method = ans.get("method", "skip")
        sess = self.f.session_for(url)
        if method == "skip" or sess is None:
            self.skipped.add(host)
            self.log(f"[-] {host}: login skipped")
            return False
        if method == "browser":
            self.log(f"[*] {host}: a browser window is open; log in there (waiting up to {self.timeout // 60} min)")
            res = browser_login(url, self.f.s.tor_proxy, self.browser_done, self.timeout, self.log)
            if not res or not res.get("cookies"):
                self.skipped.add(host)
                self.log(f"[!] {host}: no session captured; continuing without login")
                return False
            n = apply_cookies(sess, res["cookies"])
            if res.get("user_agent"):
                self.f.host_headers[host] = {"User-Agent": res["user_agent"]}
            self.logged_in[host] = "browser"
            self.log(f"[+] {host}: using your browser session ({n} cookies, kept in memory only)")
            return True
        if method == "form":
            out = form_login(sess, url, ans.get("username", ""), ans.get("password", ""), self.f.s.timeout)
            ans.clear()
            if out.ok:
                self.logged_in[host] = "form"
                self.log(f"[+] {host}: logged in with the details you typed (not saved)")
                return True
            self.log(f"[!] {host}: {out.message}")
            self.skipped.add(host)
            return False
        self.skipped.add(host)
        return False
