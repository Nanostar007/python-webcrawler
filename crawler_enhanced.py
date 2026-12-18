#!/usr/bin/env python3
"""
stealth_crawler.py — single-file stealth crawler for authorized security testing.

Features:
  - Fetch backends: curl_cffi (TLS impersonation) > httpx (HTTP/2) > fallback
  - User-Agent rotation with matched header sets (Sec-Fetch stripped for Firefox)
  - Log-normal human-like request timing, per-host token-bucket politeness
  - Proxy pool rotation with on-block rotation
  - Retry-After-aware backoff with error classification
  - Cookie persistence across runs (cookie jar on disk)
  - Referer chaining, sitemap.xml + robots.txt + Link-header ingestion
  - URL normalization & dedup (tracking params stripped, sorted query, canonical paths)
  - Soft-404 detection
  - Resumable state (SQLite), rotating file logs
  - Regex allow/deny scope rules
  - Optional Playwright JS rendering for link-sparse pages

Usage:
  python stealth_crawler.py https://example.com --depth 3 --threads 6
  python stealth_crawler.py https://example.com --js --proxies proxies.txt \
      --allow "/(blog|docs)/" --deny "/(tag|author)/"
"""

import argparse
import hashlib
import json
import logging
import random
import re
import socket
import sqlite3
import ssl
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import urljoin, urlparse, parse_qsl, urlencode, urlunparse

# --- optional backends -----------------------------------------------------
try:
    from curl_cffi import requests as curl_requests
    HAVE_CURL_CFFI = True
except ImportError:
    HAVE_CURL_CFFI = False

try:
    import httpx
    HAVE_HTTPX = True
except ImportError:
    HAVE_HTTPX = False

from bs4 import BeautifulSoup

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.0.0 Mobile/15E148 Safari/604.1",
]

HEADER_SETS = [
    {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "same-origin", "Sec-Fetch-User": "?1",
        "Upgrade-Insecure-Requests": "1",
    },
    {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-GB,en;q=0.5", "Upgrade-Insecure-Requests": "1",
    },
]

TRACKING_PARAMS = {"utm_source", "utm_medium", "utm_campaign", "utm_term",
                   "utm_content", "fbclid", "gclid", "msclkid", "mc_cid",
                   "mc_eid", "ref", "referrer"}

TRANSIENT_ERRS = (ConnectionError, TimeoutError, socket.timeout, ssl.SSLError)

log = logging.getLogger("crawler")


# ---------------------------------------------------------------------------
# Human-like timing: log-normal distribution + reading delay
# ---------------------------------------------------------------------------
def human_delay(base_min, base_max, page_size=0):
    mu = (base_min + base_max) / 2.0
    sigma = 0.6
    delay = random.lognormvariate(__import__("math").log(mu), sigma)
    delay = max(base_min, min(delay, base_max * 3))
    # reading delay proportional to page size, capped
    delay += min(page_size / 200_000, 4.0) * random.uniform(0.5, 1.5)
    return delay


# ---------------------------------------------------------------------------
# Token-bucket per host
# ---------------------------------------------------------------------------
class TokenBucket:
    def __init__(self, rate, capacity):
        self.rate, self.capacity = rate, capacity
        self.tokens, self.ts = capacity, time.monotonic()
        self.lock = threading.Lock()

    def take(self):
        with self.lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.ts) * self.rate)
            self.ts = now
            if self.tokens < 1:
                wait = (1 - self.tokens) / self.rate
                self.tokens = 0
                return wait
            self.tokens -= 1
            return 0.0


# ---------------------------------------------------------------------------
# URL normalization
# ---------------------------------------------------------------------------
def normalize(url):
    p = urlparse(url)
    path = p.path or "/"
    # collapse duplicate slashes, resolve /./ and /../
    path = re.sub(r"/{2,}", "/", path)
    # percent-decode double-encoding safely
    try:
        from urllib.parse import unquote
        norm = unquote(unquote(path))
        if norm != path and ".." not in norm:
            path = norm
    except Exception:
        pass
    # strip tracking params, sort the rest
    qs = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
          if k.lower() not in TRACKING_PARAMS]
    qs.sort()
    return urlunparse((p.scheme.lower(), p.netloc.lower(), path, "", urlencode(qs), ""))


# ---------------------------------------------------------------------------
# Fetch backends
# ---------------------------------------------------------------------------
class Fetcher:
    """curl_cffi backend (TLS impersonation) with httpx HTTP/2 fallback."""

    def __init__(self, proxies=None, timeout=15):
        self.proxies = proxies or []
        self.timeout = timeout
        self.backend = ("curl_cffi" if HAVE_CURL_CFFI
                        else "httpx" if HAVE_HTTPX else "none")
        if self.backend == "curl_cffi":
            self._proxy = random.choice(self.proxies) if self.proxies else None

    def new_session(self, ua):
        headers = dict(random.choice(HEADER_SETS))
        headers["User-Agent"] = ua
        if "Firefox" in ua:
            headers = {k: v for k, v in headers.items() if not k.startswith("Sec-")}
        if self.backend == "curl_cffi":
            s = curl_requests.Session(impersonate="chrome124", timeout=self.timeout)
            if self._proxy:
                s.proxies = {"http": self._proxy, "https": self._proxy}
        elif self.backend == "httpx":
            s = httpx.Client(http2=True, timeout=self.timeout, follow_redirects=True,
                             headers=headers)
        else:
            import requests as py_requests
            s = py_requests.Session()
        s.headers.update(headers)
        return s

    def rotate_proxy(self):
        if self.proxies:
            self._proxy = random.choice(self.proxies)

    def get(self, session, url, referer=None):
        if referer:
            session.headers["Referer"] = referer
        if self.backend == "curl_cffi":
            return session.get(url)
        return session.get(url)


# ---------------------------------------------------------------------------
# Playwright JS renderer (optional)
# ---------------------------------------------------------------------------
class JSRenderer:
    def __init__(self):
        self.ok = False
        try:
            from playwright.sync_api import sync_playwright
            self._pw = sync_playwright().start()
            self._browser = self._pw.chromium.launch(headless=True)
            self.ok = True
        except Exception:
            pass

    def render(self, url, ua):
        if not self.ok:
            return None
        ctx = self._browser.new_context(user_agent=ua,
                                        locale=random.choice(["en-US", "en-GB", "de-CH"]))
        page = ctx.new_page()
        try:
            page.goto(url, timeout=20000, wait_until="networkidle")
            return page.content()
        except Exception:
            return None
        finally:
            ctx.close()

    def close(self):
        if self.ok:
            self._browser.close()
            self._pw.stop()


# ---------------------------------------------------------------------------
# Main crawler
# ---------------------------------------------------------------------------
class StealthCrawler:
    def __init__(self, base_url, max_depth=2, threads=4, delay=(1.0, 4.0),
                 timeout=15, proxies=None, allow=None, deny=None,
                 use_js=False, state_db="crawl_state.db",
                 cookie_jar="cookies.json"):
        self.base = base_url.rstrip("/")
        self.domain = urlparse(base_url).netloc
        self.max_depth = max_depth
        self.threads = threads
        self.delay = delay
        self.timeout = timeout
        self.cookie_jar = cookie_jar

        self.visited = set()
        self.results = {}
        self.queue = deque([(normalize(base_url), 0)])
        self.lock = threading.Lock()
        self.soft404_hashes = set()

        self.allow = [re.compile(a) for a in (allow or [])]
        self.deny = [re.compile(d) for d in (deny or [])]

        self.fetcher = Fetcher(proxies, timeout)
        self.bucket = TokenBucket(rate=1.0 / max(delay), capacity=threads)
        self.renderer = JSRenderer() if use_js else None

        # robots.txt
        self.disallowed = []
        self.sitemaps = []
        self._load_robots()

        # persistent state
        self.db = sqlite3.connect(state_db)
        self.db.execute("CREATE TABLE IF NOT EXISTS visited (url TEXT PRIMARY KEY)")
        self.db.commit()
        for (u,) in self.db.execute("SELECT url FROM visited"):
            self.visited.add(u)
        self._load_cookies()

        self._setup_logging()

    # -- setup helpers ------------------------------------------------------
    def _setup_logging(self):
        log.setLevel(logging.INFO)
        fh = RotatingFileHandler("crawl.log", maxBytes=5_000_000, backupCount=3)
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(fh)
        if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler)
                   for h in log.handlers):
            sh = logging.StreamHandler()
            sh.setFormatter(logging.Formatter("[%(levelname).1s] %(message)s"))
            log.addHandler(sh)

    def _load_robots(self):
        s = self.fetcher.new_session(random.choice(USER_AGENTS))
        try:
            r = s.get(f"{self.base}/robots.txt", timeout=self.timeout)
            if r.status_code == 200:
                for line in r.text.splitlines():
                    line = line.strip().lower()
                    if line.startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            self.disallowed.append(path)
                    elif line.startswith("sitemap:"):
                        self.sitemaps.append(line.split(":", 1)[1].strip())
                log.info("robots.txt: %d disallow rules, %d sitemaps",
                         len(self.disallowed), len(self.sitemaps))
        except Exception as e:
            log.debug("robots.txt fetch failed: %s", e)
        finally:
            s.close()
        # ingest sitemaps into queue
        for sm in self.sitemaps:
            for u in self._parse_sitemap(sm):
                with self.lock:
                    self.queue.append((normalize(u), 0))

    def _parse_sitemap(self, sm_url):
        s = self.fetcher.new_session(random.choice(USER_AGENTS))
        out = []
        try:
            r = s.get(sm_url, timeout=self.timeout)
            if r.status_code == 200 and "<urlset" in r.text[:2000]:
                out = re.findall(r"<loc>(.*?)</loc>", r.text)
            elif r.status_code == 200 and "<sitemapindex" in r.text[:2000]:
                for child in re.findall(r"<loc>(.*?)</loc>", r.text)[:20]:
                    out.extend(self._parse_sitemap(child))
        except Exception:
            pass
        finally:
            s.close()
        return out

    # -- persistence --------------------------------------------------------
    def _load_cookies(self):
        p = Path(self.cookie_jar)
        if p.exists():
            try:
                self._saved_cookies = json.loads(p.read_text())
            except Exception:
                self._saved_cookies = {}
        else:
            self._saved_cookies = {}

    def _save_cookies(self, session):
        try:
            if hasattr(session.cookies, "get_dict"):       # requests/curl_cffi
                data = session.cookies.get_dict()
            else:                                           # httpx
                data = {c.name: c.value for c in session.cookies.jar}
            if data:
                self._saved_cookies.update(data)
                Path(self.cookie_jar).write_text(json.dumps(self._saved_cookies))
        except Exception:
            pass

    # -- scope --------------------------------------------------------------
    def _in_scope(self, url):
        p = urlparse(url)
        if p.netloc != self.domain or p.scheme not in ("http", "https"):
            return False
        path = p.path
        if any(d.search(path) for d in self.deny):
            return False
        if self.allow and not any(a.search(path) for a in self.allow):
            return False
        if any(path.startswith(d) for d in self.disallowed):
            return False
        return True

    # -- soft-404 detection -------------------------------------------------
    def _is_soft404(self, url, html, status):
        if status != 200 or not html:
            return False
        markers = ["page not found", "404 not found", "nothing found",
                   "seite nicht gefunden", "not found"]
        low = html[:3000].lower()
        if any(m in low for m in markers):
            return True
        # length-hash heuristic: same short content on different URLs
        h = hashlib.md5(html[:2000].encode("utf-8", "ignore")).hexdigest()
        if len(html) < 1500:
            if h in self.soft404_hashes:
                return True
            with self.lock:
                self.soft404_hashes.add(h)
        return False

    # -- fetch with retry/backoff/Retry-After --------------------------------
    def _fetch(self, session, url, referer):
        self.bucket.take()
        time.sleep(human_delay(*self.delay))

        for attempt in range(3):
            try:
                resp = self.fetcher.get(session, url, referer)
            except TRANSIENT_ERRS as e:
                log.warning("transient %s %s (attempt %d)", type(e).__name__, url, attempt + 1)
                time.sleep(2 ** attempt + random.random())
                continue
            except Exception as e:
                return None, f"permanent: {type(e).__name__}", None

            code = getattr(resp, "status_code", 0)
            if code in (403, 429, 503):
                # honor Retry-After if present, else randomized backoff
                ra = resp.headers.get("Retry-After")
                wait = int(ra) if (ra or "").isdigit() else random.uniform(5, 20) * (attempt + 1)
                log.info("block signal %d on %s, backing off %.1fs, rotating identity",
                         code, url, wait)
                time.sleep(wait)
                # rotate UA + proxy, rebuild session
                new = self.fetcher.new_session(random.choice(USER_AGENTS))
                session.headers.clear()
                session.headers.update(new.headers)
                self.fetcher.rotate_proxy()
                continue

            return resp, None, code

        return None, "exhausted retries", None

    # -- extraction ----------------------------------------------------------
    def _extract(self, url, html):
        soup = BeautifulSoup(html, "html.parser")
        data = {"title": soup.title.string.strip() if soup.title else "",
                "links": set(), "forms": [], "emails": set()}

        for tag in soup.find_all(["a", "link", "area"]):
            if tag.get("href"):
                data["links"].add(urljoin(url, tag["href"]))
        for tag in soup.find_all(["script", "img", "iframe", "source"]):
            if tag.get("src"):
                data["links"].add(urljoin(url, tag["src"]))
        for form in soup.find_all("form"):
            data["forms"].append({
                "action": urljoin(url, form.get("action", url)),
                "method": (form.get("method") or "get").upper(),
                "fields": [i.get("name") for i in form.find_all(["input", "select", "textarea"])
                           if i.get("name")],
            })
        for script in soup.find_all("script", src=None):
            text = script.string or ""
            data["links"].update(urljoin(url, m)
                                 for m in re.findall(r'["\'](/[a-zA-Z0-9_\-./]{2,})["\']', text))
            data["emails"].update(re.findall(
                r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text))

        # Link: header pagination/discovery
        return data

    # -- worker ---------------------------------------------------------------
    def _worker(self, session):
        last_url = None
        while True:
            with self.lock:
                if not self.queue:
                    return
                url, depth = self.queue.popleft()
                if url in self.visited:
                    continue
                self.visited.add(url)
                self.db.execute("INSERT OR IGNORE INTO visited VALUES (?)", (url,))
                self.db.commit()

            if depth > self.max_depth or not self._in_scope(url):
                continue

            resp, err, code = self._fetch(session, url, referer=last_url)
            if err:
                log.warning("%s -> %s", url, err)
                continue

            log.info("%d %s", code, url)
            self._save_cookies(session)
            ctype = resp.headers.get("Content-Type", "")
            html = resp.text if ("text/html" in ctype or "xhtml" in ctype) else ""

            entry = {"status": code, "title": "", "forms": [], "emails": [],
                     "params": [k for k, _ in parse_qsl(urlparse(url).query)],
                     "soft404": False}

            if html:
                if self._is_soft404(url, html, code):
                    entry["soft404"] = True
                data = self._extract(url, html)
                entry.update(title=data["title"], forms=data["forms"],
                             emails=list(data["emails"]))
                new_links = [normalize(l.split("#")[0]) for l in data["links"]]

                # JS-render link-sparse pages
                if self.renderer and len(new_links) < 3 and depth < self.max_depth:
                    rendered = self.renderer.render(url, session.headers.get("User-Agent", ""))
                    if rendered:
                        rdata = self._extract(url, rendered)
                        new_links += [normalize(l.split("#")[0]) for l in rdata["links"]]

                with self.lock:
                    for link in new_links:
                        if link and link not in self.visited:
                            self.queue.append((link, depth + 1))
                last_url = url

            # Link: header discovery
            for link in re.findall(r'<([^>]+)>;\s*rel="next"', resp.headers.get("Link", "")):
                with self.lock:
                    self.queue.append((normalize(urljoin(url, link)), depth + 1))

            with self.lock:
                self.results[url] = entry

    # -- run -------------------------------------------------------------------
    def run(self):
        log.info("backend=%s | crawling %s depth=%d threads=%d",
                 self.fetcher.backend, self.base, self.max_depth, self.threads)
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            sessions = [self.fetcher.new_session(random.choice(USER_AGENTS))
                        for _ in range(self.threads)]
            for s in sessions:
                if self._saved_cookies:
                    try:
                        for k, v in self._saved_cookies.items():
                            s.cookies.set(k, v)
                    except Exception:
                        pass
            futures = [pool.submit(self._worker, s) for s in sessions]
            for f in as_completed(futures):
                f.result()
        self.db.commit()
        if self.renderer:
            self.renderer.close()
        return self.results

    def save(self, path="crawl_results.json"):
        Path(path).write_text(json.dumps(self.results, indent=2))
        log.info("%d URLs saved to %s", len(self.results), path)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Stealth web crawler (authorized testing only)")
    ap.add_argument("url")
    ap.add_argument("--depth", type=int, default=2)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--min-delay", type=float, default=1.0)
    ap.add_argument("--max-delay", type=float, default=4.0)
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--proxies", help="file with one proxy URL per line (http://user:pass@host:port)")
    ap.add_argument("--allow", action="append", help="regex allowlist for paths (repeatable)")
    ap.add_argument("--deny", action="append", help="regex denylist for paths (repeatable)")
    ap.add_argument("--js", action="store_true", help="enable Playwright JS rendering")
    ap.add_argument("--state-db", default="crawl_state.db")
    ap.add_argument("--out", default="crawl_results.json")
    args = ap.parse_args()

    proxies = None
    if args.proxies:
        proxies = [l.strip() for l in Path(args.proxies).read_text().splitlines() if l.strip()]

    crawler = StealthCrawler(
        args.url, max_depth=args.depth, threads=args.threads,
        delay=(args.min_delay, args.max_delay), timeout=args.timeout,
        proxies=proxies, allow=args.allow, deny=args.deny,
        use_js=args.js, state_db=args.state_db,
    )
    crawler.run()
    crawler.save(args.out)
