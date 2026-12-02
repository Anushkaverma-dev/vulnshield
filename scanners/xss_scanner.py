import uuid
from urllib.parse import parse_qsl, urljoin, urlparse

from bs4 import BeautifulSoup

from scanners.base import BaseScanner, Finding

MAX_TARGETS = 20
# Harmless special characters. We only check whether they come back unencoded.
# No script is ever executed.
PROBE_SPECIALS = "\"'<>"
SKIP_INPUT_TYPES = {"submit", "button", "image", "reset", "file"}


class XSSScanner(BaseScanner):
    name = "xss"
    label = "Cross-Site Scripting (XSS)"

    def run(self):
        page = self.request("GET", self.target_url)
        if "text/html" not in page.headers.get("Content-Type", ""):
            return []

        soup = BeautifulSoup(page.text, "html.parser")
        targets = self._collect_targets(page.url, soup)[:MAX_TARGETS]

        findings = []
        for method, url, params, name in targets:
            finding = self._test_parameter(url, params, name)
            if finding:
                findings.append(finding)
        return findings

    def _collect_targets(self, page_url, soup):
        """Return (method, url, params, parameter_name) tuples to test."""
        targets = []

        # 1. Query-string parameters on the page URL
        parsed = urlparse(page_url)
        base_url = parsed._replace(query="", fragment="").geturl()
        query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        for name in query_params:
            targets.append(("GET", base_url, dict(query_params), name))

        # 2. Inputs of GET forms on the page
        for form in soup.find_all("form"):
            method = (form.get("method") or "get").lower()
            if method != "get":
                continue  # POST forms can change server state, so they are not probed
            action = urljoin(page_url, form.get("action") or page_url)

            params = {}
            for field in form.find_all(["input", "textarea", "select"]):
                name = field.get("name")
                if not name:
                    continue
                if (field.get("type") or "text").lower() in SKIP_INPUT_TYPES:
                    continue
                params[name] = field.get("value", "")

            for name in params:
                targets.append(("GET", action, dict(params), name))

        return targets

    def _test_parameter(self, url, params, name):
        marker = "vsh" + uuid.uuid4().hex[:10]
        probe = marker + PROBE_SPECIALS

        test_params = dict(params)
        test_params[name] = probe
        resp = self.request("GET", url, params=test_params)

        if "text/html" not in resp.headers.get("Content-Type", ""):
            return None  # JSON or plain text is not rendered as HTML
        if marker not in resp.text:
            return None  # input was not reflected at all
        if probe not in resp.text:
            return None  # reflected, but the special characters were encoded

        return Finding(
            vuln_type=f"Possible reflected XSS in parameter '{name}'",
            severity="High",
            endpoint=url,
            description="The parameter is reflected into the HTML response with characters "
                        "such as < and \" left unencoded. An attacker could craft a link that "
                        "injects script into the page. This is a potential finding because "
                        "the scanner did not execute a browser test.",
            recommendation="Apply context-aware output encoding (HTML-encode values placed in "
                           "HTML, attribute-encode values placed in attributes, and JavaScript-"
                           "encode values placed in scripts). Validate input against an "
                           "allowlist and set a Content-Security-Policy.",
            evidence=f"Sent marker {marker} followed by \" ' < > in '{name}'. The response "
                     f"contained the characters unencoded.",
            confidence="potential",
            extra={"parameter": name},
        )
