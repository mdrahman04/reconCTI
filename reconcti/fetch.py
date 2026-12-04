"""Polite fetching for surface web and Tor: robots.txt, per-host rate limits, retries,
size caps, and text extraction from HTML, plain text and PDF (optionally JS-rendered pages)."""
from __future__ import annotations

import hashlib
import io
import re
import threading
import time
import urllib.robotparser
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .auth import is_login_wall
from .policy import Settings

MAX_BYTES = 5 * 1024 * 1024
SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|webp|svg|ico|bmp|tiff?|mp[34]|m4a|avi|mov|mkv|webm|wav|ogg|zip|rar|7z|"
                      r"gz|tgz|bz2|xz|tar|exe|msi|dmg|apk|iso|bin|woff2?|ttf|eot|otf|css|js|map)(\?|$)", re.I)


@dataclass
class Page:
    url: str
    final_url: str = ""
    status: int = 0
    content_type: str = ""
    text: str = ""
    title: str = ""
    links: List[str] = field(default_factory=list)
    error: Optional[str] = None
    via_tor: bool = False
    login_wall: bool = False
    images: List[str] = field(default_factory=list)
    ocr_chars: int = 0
    # text read from images embedded in this page, kept apart: [(image url, text)]
    image_texts: List[Tuple[str, str]] = field(default_factory=list)
    anchors: Dict[str, str] = field(default_factory=dict)   # link -> its anchor text (for focused crawling)
    fetched_at: float = 0.0          # when the response arrived (epoch seconds, UTC)
    sha256: str = ""                 # SHA-256 of the raw response body (evidence integrity)
    last_modified: str = ""          # the server's Last-Modified header, if any

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status < 300


class Fetcher:
    def __init__(self, settings: Settings, log=print):
        self.s = settings
        self.log = log
        self.clear = self._session(None)
        self.tor = self._session(settings.tor_proxy) if settings.use_tor else None
        self._robots: Dict[str, Optional[urllib.robotparser.RobotFileParser]] = {}
        self._robots_lock = threading.Lock()
        self._host_next: Dict[str, float] = {}
        self._host_lock = threading.Lock()
        self._pw = None
        self._ocr_warned = False
        self.host_headers: Dict[str, Dict[str, str]] = {}   # e.g. borrowed browser User-Agent per host

    def _session(self, proxy: Optional[str]) -> requests.Session:
        sess = requests.Session()
        sess.headers.update({"User-Agent": self.s.user_agent,
                             "Accept": "text/html,application/xhtml+xml,text/plain,application/pdf;q=0.9,*/*;q=0.5",
                             "Accept-Language": "en;q=0.9,*;q=0.5"})
        if proxy:
            sess.proxies = {"http": proxy, "https": proxy}
        return sess

    def session_for(self, url: str) -> Optional[requests.Session]:
        host = (urlparse(url).hostname or "").lower()
        if host.endswith(".onion"):
            return self.tor
        return self.clear

    # ------------------------------------------------------------ politeness
    def allowed(self, url: str) -> bool:
        if not self.s.respect_robots:
            return True
        p = urlparse(url)
        origin = f"{p.scheme}://{p.netloc}"
        with self._robots_lock:
            if origin not in self._robots:
                self._robots[origin] = self._load_robots(origin)
            rp = self._robots[origin]
        return True if rp is None else rp.can_fetch(self.s.user_agent, url)

    def _load_robots(self, origin: str) -> Optional[urllib.robotparser.RobotFileParser]:
        sess = self.session_for(origin)
        if sess is None:
            return None
        try:
            r = sess.get(origin + "/robots.txt", timeout=self.s.timeout)
        except requests.RequestException:
            return None
        if r.status_code >= 400:
            return None
        rp = urllib.robotparser.RobotFileParser()
        rp.parse(r.text.splitlines())
        return rp

    def _wait_turn(self, host: str) -> None:
        delay = self.s.rate_per_host * (3 if host.endswith(".onion") else 1)
        while True:
            with self._host_lock:
                now = time.monotonic()
                nxt = self._host_next.get(host, 0.0)
                if now >= nxt:
                    self._host_next[host] = now + delay
                    return
                wait = nxt - now
            time.sleep(min(wait, 2.0))

    # ------------------------------------------------------------ fetching
    def fetch(self, url: str) -> Page:
        url = urldefrag(url)[0]
        page = Page(url=url)
        host = (urlparse(url).hostname or "").lower()
        sess = self.session_for(url)
        page.via_tor = host.endswith(".onion")
        if sess is None:
            page.error = "onion site skipped: Tor is off (set settings.use_tor: true and run Tor)"
            return page
        if not self.allowed(url):
            page.error = "disallowed by robots.txt"
            return page
        if self.s.render_js and not page.via_tor:
            rendered = self._render(url)
            if rendered is not None:
                return rendered
        last_err = None
        for attempt in range(3):
            self._wait_turn(host)
            try:
                r = sess.get(url, timeout=self.s.timeout * (2 if page.via_tor else 1), stream=True,
                             allow_redirects=True, headers=self.host_headers.get(host))
                if r.status_code in (429, 502, 503, 504) and attempt < 2:
                    last_err = f"HTTP {r.status_code}"
                    time.sleep(2 * (attempt + 1))
                    continue
                page.status = r.status_code
                page.final_url = r.url
                page.content_type = (r.headers.get("Content-Type") or "").lower()
                body = b""
                for chunk in r.iter_content(65536):
                    body += chunk
                    if len(body) > MAX_BYTES:
                        break
                r.close()
                page.fetched_at = time.time()
                page.sha256 = hashlib.sha256(body).hexdigest()
                page.last_modified = r.headers.get("Last-Modified") or ""
                if r.status_code in (401, 403):
                    raw = body.decode(r.encoding or "utf-8", errors="replace")
                    if is_login_wall(r.status_code, url, page.final_url, raw, 0):
                        page.login_wall = True
                        page.error = "login required"
                        return page
                if not (200 <= r.status_code < 300):
                    page.error = f"HTTP {r.status_code}"
                    return page
                self._extract(page, body, r.encoding)
                if page.login_wall:
                    page.error = "login required"
                elif self.s.ocr:
                    self._ocr(page, body)
                return page
            except requests.RequestException as e:
                last_err = f"{e.__class__.__name__}"
                if attempt < 2:
                    time.sleep(1.5 * (attempt + 1))
        page.error = last_err or "request failed"
        return page

    def _extract(self, page: Page, body: bytes, encoding: Optional[str]) -> None:
        ct = page.content_type
        if ct.startswith("image/"):
            return  # handled by OCR
        if "pdf" in ct or page.url.lower().endswith(".pdf"):
            page.text = pdf_text(body)
            return
        text = body.decode(encoding or "utf-8", errors="replace")
        if "html" in ct or "<html" in text[:2000].lower() or "<body" in text[:5000].lower():
            page.text, page.title, page.links, page.images, page.anchors = html_text(text, page.final_url or page.url)
            page.login_wall = is_login_wall(page.status, page.url, page.final_url or page.url, text, len(page.text))
        else:
            page.text = text

    # ------------------------------------------------------------ OCR
    def _ocr(self, page: Page, body: bytes) -> None:
        from . import ocr
        if not ocr.available():
            if self._ocr_warned is False:
                self._ocr_warned = True
                self.log("[!] OCR is on but no OCR engine is installed: pip install rapidocr_onnxruntime pypdfium2")
            return
        found: List[str] = []
        ct = page.content_type
        if ct.startswith("image/"):
            t = ocr.image_text(body)
            if t:
                found.append(t)
        elif ("pdf" in ct or page.url.lower().endswith(".pdf")) and len(page.text.strip()) < 50:
            t = ocr.pdf_text(body)
            if t:
                found.append(t)
        else:
            for src in page.images[: self.s.ocr_max_images]:
                data = self._get_image(src)
                t = ocr.image_text(data) if data else ""
                if t:
                    page.image_texts.append((src, t))
                    page.ocr_chars += len(t)
        if found:
            extra = "\n\n".join(found)
            page.ocr_chars += len(extra)
            page.text = (page.text + "\n\n" + extra).strip()

    def _get_image(self, url: str) -> Optional[bytes]:
        host = (urlparse(url).hostname or "").lower()
        sess = self.session_for(url)
        if sess is None or not self.allowed(url):
            return None
        self._wait_turn(host)
        try:
            r = sess.get(url, timeout=self.s.timeout, stream=True, headers=self.host_headers.get(host))
            if r.status_code != 200 or not (r.headers.get("Content-Type") or "").startswith("image/"):
                r.close()
                return None
            data = b""
            for chunk in r.iter_content(65536):
                data += chunk
                if len(data) > 4 * 1024 * 1024:
                    r.close()
                    return None
            r.close()
            return data if len(data) > 2048 else None   # skip icons/spacers
        except requests.RequestException:
            return None

    def _render(self, url: str) -> Optional[Page]:
        try:
            from playwright.sync_api import sync_playwright  # type: ignore
        except ImportError:
            if self._pw is None:
                self._pw = False
                self.log("[!] render_js is on but Playwright is not installed: pip install playwright && "
                         "playwright install chromium. Falling back to plain HTTP.")
            return None
        host = (urlparse(url).hostname or "").lower()
        self._wait_turn(host)
        try:
            with sync_playwright() as p:
                b = p.chromium.launch()
                pg = b.new_page(user_agent=self.s.user_agent)
                resp = pg.goto(url, timeout=self.s.timeout * 2000, wait_until="networkidle")
                html = pg.content()
                b.close()
            page = Page(url=url, final_url=url, status=resp.status if resp else 200, content_type="text/html",
                        fetched_at=time.time(), sha256=hashlib.sha256(html.encode("utf-8")).hexdigest())
            page.text, page.title, page.links, page.images, page.anchors = html_text(html, url)
            page.login_wall = is_login_wall(page.status, url, url, html, len(page.text))
            if page.login_wall:
                page.error = "login required"
            return page
        except Exception as e:  # browser errors should not kill the run
            self.log(f"[!] JS render failed for {url}: {e.__class__.__name__}")
            return None


BLOCK_TAGS = ("p", "div", "li", "tr", "br", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article",
              "pre", "td", "th", "dd", "dt", "header", "footer", "blockquote", "table", "ul", "ol", "form")


def html_text(html: str, base: str):
    soup = BeautifulSoup(html, "lxml")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    links = []
    anchors: Dict[str, str] = {}
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("mailto:", "tel:", "javascript:", "data:")):
            continue
        u = urldefrag(urljoin(base, href))[0]
        if u.startswith(("http://", "https://")):
            links.append(u)
            label = " ".join((a.get_text(" ", strip=True) + " " + (a.get("title") or "")).split())[:200]
            if label and u not in anchors:
                anchors[u] = label
    images = []
    for im in soup.find_all("img"):
        src = (im.get("src") or im.get("data-src") or "").strip()
        if not src or src.startswith("data:") or src.lower().endswith((".svg", ".ico")):
            continue
        try:
            w, h = int(im.get("width") or 999), int(im.get("height") or 999)
        except ValueError:
            w = h = 999
        if w < 80 or h < 40:
            continue
        u = urljoin(base, src)
        if u.startswith(("http://", "https://")):
            images.append(u)
    for t in soup(["script", "style", "noscript", "template", "svg"]):
        t.decompose()
    # mailto/tel values are exposures too
    extra = []
    for a in soup.find_all("a", href=True):
        h = a["href"]
        if h.startswith(("mailto:", "tel:")):
            extra.append(h.split(":", 1)[1].split("?")[0])
    for tag in soup.find_all(BLOCK_TAGS):
        tag.insert_before("\n")
    text = soup.get_text(" ")
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r" ?\n ?", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if extra:
        text += "\n" + "\n".join(extra)
    return text, title, list(dict.fromkeys(links)), list(dict.fromkeys(images)), anchors


def pdf_text(body: bytes) -> str:
    try:
        from pypdf import PdfReader  # type: ignore
    except ImportError:
        return ""
    try:
        reader = PdfReader(io.BytesIO(body))
        return "\n".join((p.extract_text() or "") for p in reader.pages[:50])
    except Exception:
        return ""


IMAGE_EXT = re.compile(r"\.(png|jpe?g|gif|webp|bmp|tiff?)(\?|$)", re.I)


def crawlable(url: str, allow_images: bool = False) -> bool:
    if not url.startswith(("http://", "https://")):
        return False
    path = urlparse(url).path or ""
    if allow_images and IMAGE_EXT.search(path):
        return True
    return not SKIP_EXT.search(path)


def private_host(url: str) -> bool:
    """True for localhost and private, loopback, link-local or reserved IP addresses. Links found on
    public pages are never followed to these, so a page cannot steer a scan into your own network
    (a starting page you give yourself may still be one)."""
    import ipaddress
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified \
        or ip.is_multicast


def check_tor(settings: Settings) -> Optional[bool]:
    """True if traffic exits through Tor, False if the proxy works but is not Tor, None if unreachable."""
    sess = requests.Session()
    sess.proxies = {"http": settings.tor_proxy, "https": settings.tor_proxy}
    try:
        r = sess.get("https://check.torproject.org/api/ip", timeout=30)
        return bool(r.json().get("IsTor"))
    except (requests.RequestException, ValueError):
        return None
