import os
from urllib.parse import parse_qsl, urljoin, urlparse

from bs4 import BeautifulSoup

from scanners.base import BaseScanner, Finding

MAX_TARGETS = 20
ERROR_PROBES = ("'", '"')
ERROR_SIGNATURES = (
    "you have an error in your sql syntax",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "unterminated quoted string",
    "sqlstate[",
    "sqlite3.operationalerror",
    "syntax error at or near",
    "pg_query()",
    "ora-00933",
    "ora-01756",
    "mysql_fetch",
    "warning: mysql",
    "unrecognized token",
)
SKIP_INPUT_TYPES = {"submit", "button", "image", "reset", "file"}

# Time-based checks are off by default. Enable only against a system you own.
TIME_BASED_ENABLED = os.environ.get("SQLI_TIME_BASED", "0") == "1"
TIME_THRESHOLD = 2.8
TIME_PAYLOADS = ("' AND SLEEP(3)-- -", "'||pg_sleep(3)-- -")


class SQLInjectionScanner(BaseScanner):
    name = "sqli"
    label = "SQL Injection"

    def run(self):
        page = self.request("GET", self.target_url)
        soup = BeautifulSoup(page.text, "html.parser")
        targets = self._collect_targets(page.url, soup)[:MAX_TARGETS]

        findings = []
        for url, params, name in targets:
            finding = self._test_parameter(url, params, name)
            if finding:
                findings.append(finding)
        return findings

    def _collect_targets(self, page_url, soup):
        targets = []

        parsed = urlparse(page_url)
        base_url = parsed._replace(query="", fragment="").geturl()
        query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        for name in query_params:
            targets.append((base_url, dict(query_params), name))

        for form in soup.find_all("form"):
            if (form.get("method") or "get").lower() != "get":
                continue  # POST forms can change data, so they are not tested
            action = urljoin(page_url, form.get("action") or page_url)
            params = {}
            for field in form.find_all(["input", "textarea", "select"]):
                name = field.get("name")
                if not name or (field.get("type") or "text").lower() in SKIP_INPUT_TYPES:
                    continue
                params[name] = field.get("value", "")
            for name in params:
                targets.append((action, dict(params), name))
        return targets

    def _send(self, url, params, name, value):
        probe_params = dict(params)
        probe_params[name] = value
        return self.request("GET", url, params=probe_params)

    def _is_text(self, resp):
        return "text/" in resp.headers.get("Content-Type", "")

    def _test_parameter(self, url, params, name):
        original = params.get(name, "")
        baseline = self._send(url, params, name, original)
        baseline_text = baseline.text.lower() if self._is_text(baseline) else ""
        baseline_time = baseline.elapsed.total_seconds()

        # Error-based: a database error that is absent from the normal response
        for char in ERROR_PROBES:
            resp = self._send(url, params, name, original + char)
            if not self._is_text(resp):
                continue
            body = resp.text.lower()
            for sig in ERROR_SIGNATURES:
                if sig in body and sig not in baseline_text:
                    return self._finding(
                        url, name, "error-based",
                        f"Appending {char} to '{name}' produced a database error matching "
                        f"'{sig}' that the normal response did not contain.",
                    )

        # Time-based (optional): repeat the delay to rule out network jitter
        if TIME_BASED_ENABLED:
            for payload in TIME_PAYLOADS:
                first = self._send(url, params, name, original + payload)
                if first.elapsed.total_seconds() - baseline_time < TIME_THRESHOLD:
                    continue
                second = self._send(url, params, name, original + payload)
                if second.elapsed.total_seconds() - baseline_time >= TIME_THRESHOLD:
                    return self._finding(
                        url, name, "time-based",
                        f"A delay payload in '{name}' caused a repeated delay of at least "
                        f"{TIME_THRESHOLD}s compared with the baseline.",
                    )
        return None

    def _finding(self, url, name, technique, evidence):
        return Finding(
            vuln_type=f"Possible SQL Injection ({technique}) in parameter '{name}'",
            severity="High",
            endpoint=url,
            description="User input in this parameter appears to reach a database query "
                        "without parameterisation. An attacker could read or change data. "
                        "This is a potential finding: database behaviour was observed but "
                        "exploitability was not confirmed.",
            recommendation="Use parameterised queries or prepared statements for all database "
                           "access. Validate input against an allowlist, use least-privilege "
                           "database accounts, and hide database error details from users.",
            evidence=evidence,
            confidence="potential",
            extra={"parameter": name, "technique": technique},
        )
