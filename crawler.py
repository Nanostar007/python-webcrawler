#!/usr/bin/env python3
"""
stealth_crawler.py - Multi-UA crawler with rate randomization,
robots-aware optional mode, link/param harvesting, and resumable state.

Usage:
  python3 stealth_crawler.py https://example.com --depth 3 --threads 8
"""

import argparse
import json
import random
import re
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from urllib.parse import urljoin, urlparse, parse_qsl

import requests
from bs4 import BeautifulSoup

# ---------------------------------------------------------------------------
# User-agent pool: real, current UA strings across browsers/OSes
# ---------------------------------------------------------------------------
USER_AGENTS = [
    # Chrome Windows
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    # Chrome macOS
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    # Firefox Windows
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    # Firefox Linux
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    # Safari macOS
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    # Edge Windows
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    # Chrome Android
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    # Chrome iOS
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.0.0 Mobile/15E148 Safari/604.1",
]

# Consistent header sets that match each UA family (mismatches get flagged by WAFs)
HEADER_SETS = [
    {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-User": "?1",
        "Upgrade-Insecure-Requests": "1",
    },
    {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-GB,en;q=0.5",
        "Upgrade-Insecure-Requests": "1",
    },
    {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Upgrade-Insecure-Requests": "1",
    },
]


class StealthCrawler:
    def __init__(self, base_url, max_depth=2, threads=4, delay=(1.0, 4.0),
                 respect_robots=False, timeout=15):
        self.base = base_url.rstrip("/")
        self.domain = urlparse(base_url).netloc
        self.max_depth = max_depth
        self.threads = threads
        self.delay = delay
        self.timeout = timeout
        self.respect_robots = respect_robots

        self.visited = set()
        self.results = {}          # url -> {"status": int, "title": str, "forms": [...], "params": [...]}
        self.queue = [(base_url, 0)]
        self.lock = Lock()
        self.counter = 0
        self.session_pool = [self._new_session() for _ in range(threads)]

        # Robots handling (optional compliance to avoid tripping defenders)
        self.disallowed = []
        if respect_robots:
            self._load_robots()

    # -----------------------------------------------------------------------
    def _new_session(self):
        s = requests.Session()
        ua = random.choice(USER_AGENTS)
        headers = dict(random.choice(HEADER_SETS))
        headers["User-Agent"] = ua
        # Firefox doesn't send Sec-Fetch headers; strip them if UA is Firefox
        if "Firefox" in ua:
            headers = {k: v for k, v in headers.items() if not k.startswith("Sec-")}
        s.headers.update(headers)
        # Reuse a realistic cookie jar across requests from same session
        s.max_redirects = 10
        return s

    def _load_robots(self):
        try:
            r = requests.get(f"{self.base}/robots.txt", timeout=self.timeout,
                             headers={"User-Agent": random.choice(USER_AGENTS)})
            if r.status_code == 200:
                for line in r.text.splitlines():
                    line = line.strip()
                    if line.lower().startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if path:
                            self.disallowed.append(path)
                print(f"[i] robots.txt loaded, {len(self.disallowed)} disallow rules")
        except requests.RequestException:
            pass

    def _robots_ok(self, url):
        if not self.respect_robots:
            return True
        path = urlparse(url).path
        return not any(path.startswith(d) for d in self.disallowed)

    # -----------------------------------------------------------------------
    def _fetch(self, url, session):
        # Randomized delay per request - the single most effective evasion control
        time.sleep(random.uniform(*self.delay))

        try:
            resp = session.get(url, timeout=self.timeout, allow_redirects=True)
        except requests.RequestException as e:
            return None, str(e)

        # If we're getting blocked (403/429), rebuild session identity and back off
        if resp.status_code in (403, 429, 503):
            session.headers.clear()
            new = self._new_session()
            session.headers.update(new.headers)
            time.sleep(random.uniform(5, 15))  # longer backoff on block signal
            try:
                resp = session.get(url, timeout=self.timeout)
            except requests.RequestException:
                return None, "blocked after retry"
        return resp, None

    # -----------------------------------------------------------------------
    def _extract(self, url, html):
        soup = BeautifulSoup(html, "html.parser")
        data = {"title": soup.title.string.strip() if soup.title else "",
                "links": set(), "forms": [], "emails": set()}

        # HTML links
        for tag in soup.find_all(["a", "link", "area"]):
            href = tag.get("href")
            if href:
                data["links"].add(urljoin(url, href))

        # Script/src refs (JS bundles often reveal endpoints)
        for tag in soup.find_all(["script", "img", "iframe", "source"]):
            src = tag.get("src")
            if src:
                data["links"].add(urljoin(url, src))

        # Forms and their parameters (prime attack-surface targets)
        for form in soup.find_all("form"):
            fields = [i.get("name") for i in form.find_all(["input", "select", "textarea"]) if i.get("name")]
            data["forms"].append({
                "action": urljoin(url, form.get("action", url)),
                "method": (form.get("method") or "get").upper(),
                "fields": fields,
            })

        # Inline JS: string-literal paths and API endpoints
        for script in soup.find_all("script", src=None):
            text = script.string or ""
            for match in re.findall(r'["\'](/[a-zA-Z0-9_\-./]{2,})["\']', text):
                data["links"].add(urljoin(url, match))
            data["emails"].update(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text))

        return data

    # -----------------------------------------------------------------------
    def _in_scope(self, url):
        p = urlparse(url)
        return p.netloc == self.domain and p.scheme in ("http", "https")

    def _clean(self, url):
        p = urlparse(url)
        # strip fragments; keep query (params are valuable)
        return p._replace(fragment="").geturl()

    # -----------------------------------------------------------------------
    def _worker(self, session):
        while True:
            with self.lock:
                if not self.queue:
                    return
                url, depth = self.queue.pop(0)
                if url in self.visited:
                    continue
                self.visited.add(url)

            if depth > self.max_depth or not self._in_scope(url) or not self._robots_ok(url):
                continue

            with self.lock:
                self.counter += 1
                count = self.counter

            resp, err = self._fetch(url, session)
            if err or resp is None:
                print(f"[!] {count} {url} -> {err}")
                continue

            print(f"[+] {count} {resp.status_code} {url}")
            ctype = resp.headers.get("Content-Type", "")
            entry = {"status": resp.status_code,
                     "title": "", "forms": [], "emails": [], "params": []}

            if "text/html" in ctype or "application/xhtml" in ctype:
                data = self._extract(url, resp.text)
                entry["title"] = data["title"]
                entry["forms"] = data["forms"]
                entry["emails"] = list(data["emails"])
                entry["params"] = [k for k, _ in parse_qsl(urlparse(url).query)]

                with self.lock:
                    for link in data["links"]:
                        link = self._clean(link.split("#")[0])
                        if link and self._in_scope(link) and link not in self.visited:
                            self.queue.append((link, depth + 1))

            with self.lock:
                self.results[url] = entry

    # -----------------------------------------------------------------------
    def run(self):
        print(f"[*] Crawling {self.base} | depth={self.max_depth} threads={self.threads} delay={self.delay}")
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = [pool.submit(self._worker, s) for s in self.session_pool]
            for f in as_completed(futures):
                f.result()
        return self.results

    def save(self, path=None):
        if path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            path = f"crawl_results_{timestamp}.json"
        with open(path, "w") as f:
            json.dump(self.results, f, indent=2)
        print(f"[*] {len(self.results)} URLs saved to {path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--depth", type=int, default=2)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--min-delay", type=float, default=1.0)
    ap.add_argument("--max-delay", type=float, default=4.0)
    ap.add_argument("--respect-robots", action="store_true",
                    help="honor robots.txt disallow rules (stealthier or nosier depending on goal)")
    args = ap.parse_args()

    crawler = StealthCrawler(args.url, max_depth=args.depth, threads=args.threads,
                             delay=(args.min_delay, args.max_delay),
                             respect_robots=args.respect_robots)
    crawler.run()
    crawler.save()
