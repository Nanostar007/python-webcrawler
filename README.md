# python-webcrawler

A stealth-oriented Python web crawler built for reconnaissance during
authorized security assessments. It maps endpoints, forms, parameters,
and embedded resources while rotating browser fingerprints, timing
patterns, and TLS identities to avoid triggering rate-limiters and WAF
fingerprinting.

> **Disclaimer:** This tool is intended for use against systems you are
> explicitly authorized to test. Unauthorized scanning of systems you do
> not own or have permission to assess is illegal.

## Features

### Evasion
- **TLS fingerprint impersonation** — uses `curl_cffi` to make the TLS
  handshake (JA3/JA4) match the claimed browser, when installed
- **HTTP/2 support** — `httpx` backend negotiates HTTP/2 like real browsers
- **User-Agent rotation** — realistic UA pool across Chrome, Firefox,
  Safari, Edge, and mobile, with header sets matched per browser family
  (`Sec-Fetch-*` stripped for Firefox to avoid fingerprint mismatch)
- **Human-like timing** — log-normal request intervals plus
  page-size-proportional reading delay (not flat random delays)
- **Per-host token bucket** — politeness budget independent of thread count
- **Proxy rotation** — optional proxy pool with rotation on block signals
- **Retry-After-aware backoff** — honors server `Retry-After` headers on
  429/503, rotates session identity on 403/429/503
- **Cookie persistence** — cookie jar saved to disk; later runs resume
  with an established identity
- **Referer chaining** — links are followed with realistic Referer headers

### Recon quality
- **Rich extraction** — pages, titles, forms (action/method/fields),
  query parameters, email addresses, and endpoints from inline JavaScript
- **sitemap.xml & robots.txt ingestion** — seed URLs from sitemaps and
  enforce robots.txt disallow rules
- **Link-header discovery** — follows `rel="next"` pagination headers
- **URL normalization & dedup** — tracking params stripped, query sorted,
  double-slash/encoding canonicalized
- **Soft-404 detection** — content markers plus short-page hash heuristic
- **JavaScript rendering** — optional Playwright mode for link-sparse
  pages (SPAs, lazy-loaded content)

### Engineering
- **Resumable state** — visited set persisted to SQLite; crashes don't
  restart the crawl from zero
- **Scope rules** — regex allow/deny lists plus robots.txt, all enforced
- **Rotating file logs** — `crawl.log` with size-based rotation
- **Transient error classification** — only retries recoverable errors
- **Concurrent crawling** — thread pool with independent sessions

## Installation

```bash
git clone https://github.com/<your-username>/python-webcrawler.git
cd python-webcrawler
python -m venv .venv
source .venv/bin/activate      # Linux/macOS
.venv\Scripts\activate         # Windows PowerShell
pip install httpx beautifulsoup4

# optional (recommended for best evasion):
pip install curl_cffi                                   # TLS impersonation
pip install playwright && playwright install chromium   # JS rendering
```
The fetch backend is selected automatically: curl_cffi (TLS impersonation) → httpx (HTTP/2) → error if neither is installed.

Usage

```bash



python crawler_enhanced.py <url> [options]
````

````bash

Option	Default	Description
url	—	Base URL to start crawling (required)
--depth	2	Maximum crawl depth
--threads	4	Number of concurrent workers
--min-delay	1.0	Minimum base delay between requests (seconds)
--max-delay	4.0	Maximum base delay between requests (seconds)
--timeout	15	Per-request timeout (seconds)
--proxies	—	File with one proxy URL per line (http://user:pass@host:port)
--allow	—	Regex allowlist for paths (repeatable)
--deny	—	Regex denylist for paths (repeatable)
--js	off	Enable Playwright JS rendering for link-sparse pages
--state-db	crawl_state.db	SQLite file for resumable state
--out	crawl_results.json	Output file
````

Examples
Quick smoke test:

```bash



python crawler_enhanced.py https://example.com --depth 1 --min-delay 0.2 --max-delay 0.5

````
Full crawl with conservative pacing and scope rules:


````

python crawler_enhanced.py https://example.com --depth 3 --threads 4 \
    --allow "/(blog|docs)/" --deny "/(tag|author)/"
Crawl through a proxy pool with JavaScript rendering:

````bash



python crawler_enhanced.py https://example.com --depth 2 --js --proxies proxies.txt

````
Output files


````File	Purpose
crawl_results.json	Structured crawl results
crawl_state.db	Visited-URL state (resume support)
crawl.log	Rotating log of all requests and errors
cookies.json	Persistent cookie jar across runs
````
Result format
````json



{
  "https://example.com/": {
    "status": 200,
    "title": "Example Domain",
    "forms": [
      {
        "action": "https://example.com/search",
        "method": "GET",
        "fields": ["q"]
      }
    ],
    "emails": [],
    "params": [],
    "soft404": false
  }
}
````
Roadmap / Known Limitations
No proxy health-checking yet (failed proxies are rotated but not pruned)
No JA3 customization beyond curl_cffi presets
Playwright rendering triggers only on link-sparse pages, not globally
No per-path-group rate differentiation (e.g. slower on /api/*)
License
This project is licensed under the GNU General Public License v3.0.





```gitignore
crawl_state.db
crawl.log
crawl.log.*
cookies.json
