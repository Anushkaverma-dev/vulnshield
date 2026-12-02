# VULNSHIELD: Web Application Vulnerability Scanner

VULNSHIELD is a BTech CSE mini project. It scans websites you are authorized to test for common web vulnerabilities based on OWASP Top 10 principles, stores results in SQLite, and exports PDF and CSV reports.

**Authorized testing only.** Scan only systems you own or have written permission to test.

## Features

- Six scanner modules: SQL injection, reflected XSS, CSRF, directory and file exposure, security headers, and additional checks.
- Background scans with live progress polling and cancellation.
- Indicative 0 to 100 security score. This is a project measure, not an official OWASP rating.
- Dashboard with live statistics and a Chart.js severity chart.
- PDF report (ReportLab) and CSV export for every finished scan.
- SSRF protection: private, loopback, link-local, and metadata addresses are blocked on every request and redirect hop.

## Setup

    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    cp .env.example .env
    python3 -m database.db

Edit `.env` and set `SECRET_KEY` to a long random string.

## Run the app

    python3 app.py

Open http://127.0.0.1:8000

## Run the lab target

The lab is a deliberately vulnerable app on 127.0.0.1:5001. It uses synthetic data and must never be deployed.

In a second terminal, run `python3 lab/vulnerable_app.py`. In the terminal running the API, set this variable before starting it, so the scanner can reach only that exact host and port:

    export SCANNER_LAB_TARGETS=127.0.0.1:5001
    python3 app.py

Then scan `http://127.0.0.1:5001/product?id=1`. Expect a High SQL injection finding and a Critical `/.env` finding.

## Architecture

    Browser (HTML, CSS, JS, Chart.js)
            |  fetch() JSON
            v
    app.py            views.py (pages)    reports/routes.py (CSV, PDF)
            |
            v
    scanners/orchestrator.py   runs modules in a background thread
            |  scanners/*.py   six modules, all inherit BaseScanner
            |  security/url_guard.py   SSRF checks
            v
    database/db.py   SQLite: scans, findings, scan_progress

Each scanner returns `Finding` objects. The orchestrator saves them, updates progress after each module, and computes the score. Findings are labelled `confirmed` (directly observed) or `potential` (needs manual verification).

## Configuration

| Setting | Default | Purpose |
|---|---|---|
| `REQUEST_TIMEOUT` | 8 s | Per-request timeout |
| `MAX_REQUESTS_PER_SCAN` | 300 | Hard request cap per scan |
| `REQUEST_DELAY` | 0.2 s | Delay between requests |
| `SQLI_TIME_BASED` | 0 | Enable time-based SQLi checks (only against systems you own) |

## Security controls

- URL validation: only http and https, no embedded credentials, length limit.
- SSRF guard: blocks loopback, private, link-local (including 169.254.169.254), multicast, reserved, and unspecified addresses. It checks every redirect hop.
- Request budget, rate limiting, and timeouts.
- JSON required for all write requests, which blocks cross-site form submissions to the API.
- Security headers on every response, with a separate CSP for pages and API responses.
- CSV formula-injection protection in exports.
- Errors are logged to the server console only, never returned to the browser.

## Known limitations

- The SSRF guard resolves DNS before the request. DNS rebinding could in theory change the answer between the check and the connection. The fix is to pin the validated IP for the connection.
- Scanners test only the URL you provide, plus GET parameters and forms found on that page. They do not crawl the whole site.
- Reflected XSS and SQL injection results are potential findings. The scanner does not run a browser or extract data.

## Testing

| Module | Test target | Expected result |
|---|---|---|
| SQL injection | `/product?id=1` | High, error-based, parameter `id` |
| XSS | `/search?q=test` | High, potential, parameter `q` |
| CSRF | `/` (POST form on `/feedback`) | Medium or Low, potential |
| Directory | `/.env` on the lab | Critical, confirmed |
| Headers | Any page | Missing CSP, HSTS, and others |
| Additional | HTTP lab target | High, unencrypted HTTP |

## Project structure

    app.py                  Flask app, API, security headers
    config.py               Settings from environment variables
    views.py                Page routes
    database/               SQLite schema and connection helpers
    scanners/               Six scanner modules and orchestrator
    security/url_guard.py   SSRF and URL validation
    reports/                PDF and CSV generation and routes
    templates/              Jinja2 pages
    static/                 CSS and JavaScript
    lab/                    Intentionally vulnerable test app
