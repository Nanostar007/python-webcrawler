# ⚙️Python-webcrawler

A stealth-oriented Python web crawler built for reconnaissance during
authorized security assessments. It maps endpoints, forms, parameters,
and embedded resources while rotating browser fingerprints to avoid
triggering rate-limiters and WAF fingerprinting.

> **Disclaimer:** This tool is intended for use against systems you are
> explicitly authorized to test. Unauthorized scanning of systems you do
> not own or have permission to assess is illegal.

## Features

- **User-Agent rotation** — pool of realistic, current UA strings across
  Chrome, Firefox, Safari, Edge, and mobile browsers
- **Consistent header fingerprints** — header sets matched to each UA
  family (e.g. `Sec-Fetch-*` headers only sent with Chromium UAs) to
  avoid mismatch-based bot detection
- **Randomized request delays** — configurable uniform-random timing to
  defeat fixed-interval rate limiting
- **Per-thread session persistence** — realistic cookie jars instead of
  stateless requests
- **Automatic backoff** — detects 403/429/503 block signals, rebuilds
  session identity, and backs off with randomized jitter
- **Concurrent crawling** — thread pool with independent sessions
- **Rich extraction** — pages, titles, forms (action/method/fields),
  query parameters, email addresses, and endpoints from inline JS
- **Optional robots.txt compliance** — toggle via `--respect-robots`
- **JSON results export** — structured output for downstream tooling

## Installation

```bash
git clone https://github.com/Nanostar007/python-webcrawler.git
cd python-webcrawler
python -m venv .venv
source .venv/bin/activate      # Linux/macOS
.venv\Scripts\activate         # Windows PowerShell
pip install requests beautifulsoup4
```

## Usage

```bash
python crawler.py <url> [options]
```

| Option | Default | Description |
|---|---|---|
| `url` | — | Base URL to start crawling (required) |
| `--depth` | 2 | Maximum crawl depth |
| `--threads` | 4 | Number of concurrent workers |
| `--min-delay` | 1.0 | Minimum delay between requests (seconds) |
| `--max-delay` | 4.0 | Maximum delay between requests (seconds) |
| `--respect-robots` | off | Honor robots.txt disallow rules |

## Examples

Quick smoke test:

```bash
python crawler.py https://example.com --depth 1 --min-delay 0.2 --max-delay 0.5
```

Full crawl with conservative pacing:

```bash
python crawler.py https://example.com --depth 3 --threads 4
```

Results are written to `crawl_results.json`.

## Output

`crawl_results.json` contains one entry per discovered URL:

```json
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
    "params": []
  }
}
```

## Known Limitations

- No JavaScript rendering — dynamically generated content on SPAs is not discovered (a Playwright-based fetch layer is on the roadmap)
- No TLS fingerprint impersonation — targets using JA3/JA4 fingerprinting can still detect the crawler (consider `curl_cffi` for such targets)
- No proxy rotation — single-IP crawling can be rate-limited

## License

This project is licensed under the GNU General Public License v3.0.

https://github.com/Nanostar007/python-webcrawler/

## .gitignore

```gitignore
# --- Python ---
__pycache__/
*.py[cod]
*$py.class
*.so

# --- Virtual environments ---
.venv/
venv/
env/
ENV/

# --- Distribution / packaging ---
build/
dist/
*.egg-info/
*.egg
pip-wheel-metadata/

# --- Tool output / results ---
crawl_results.json
*.log
hydra_hits.txt
recovered.txt
*.session

# --- IDEs / editors ---
.idea/
.vscode/
*.swp
*.swo

# --- OS junk ---
.DS_Store
Thumbs.db
desktop.ini

# --- Wordlists / sensitive data ---
wordlists/
*.txt.gz
passwords*.txt
users*.txt
```

Have fun...
