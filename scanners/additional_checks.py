import uuid
from urllib.parse import urlparse

from scanners.base import BaseScanner, Finding

ERROR_SIGNATURES = (
    "traceback (most recent call last)",
    "stack trace",
    "stacktrace",
    "fatal error",
    "debug mode",
    "werkzeug debugger",
    "django.core.exceptions",
    "sqlstate",
)
VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")


def _set_cookie_list(resp):
    """Return each Set-Cookie header separately (Expires dates contain commas)."""
    try:
        values = resp.raw.headers.getlist("Set-Cookie")
    except Exception:
        values = []
    if not values and resp.headers.get("Set-Cookie"):
        values = [resp.headers.get("Set-Cookie")]
    return values


class AdditionalChecksScanner(BaseScanner):
    name = "additional"
    label = "Additional Security Checks"

    def run(self):
        page = self.request("GET", self.target_url)
        headers = {k.lower(): v for k, v in page.headers.items()}

        findings = []
        findings += self._check_transport(page)
        findings += self._check_cookies(page.url, _set_cookie_list(page))
        findings += self._check_disclosure(page.url, headers)
        findings += self._check_error_handling(page.url)
        return findings

    def _check_transport(self, page):
        findings = []
        requested_scheme = urlparse(self.target_url).scheme
        final_scheme = urlparse(page.url).scheme

        if final_scheme == "http":
            # Covers both a plain HTTP target and an HTTPS target that downgraded to HTTP
            if requested_scheme == "https":
                vuln, desc = ("HTTPS redirects to plain HTTP",
                              "The site started on HTTPS but ended on an HTTP URL. "
                              "This is an insecure redirect that exposes traffic and "
                              "cookies to network attackers.")
            else:
                vuln, desc = ("Site served over unencrypted HTTP",
                              "All traffic, including credentials and session cookies, "
                              "travels in cleartext and can be read or modified by anyone "
                              "on the network path.")
            findings.append(Finding(
                vuln_type=vuln,
                severity="High",
                endpoint=page.url,
                description=desc,
                recommendation="Serve the whole site over HTTPS with a valid certificate, "
                               "redirect HTTP to HTTPS, and enable HSTS.",
                evidence=f"Final response URL: {page.url}",
                confidence="confirmed",
            ))
        return findings

    def _check_cookies(self, url, set_cookies):
        findings = []
        is_https = urlparse(url).scheme == "https"

        for raw in set_cookies:
            parts = [p.strip() for p in raw.split(";")]
            name = parts[0].split("=", 1)[0]
            attrs = {p.split("=", 1)[0].lower() for p in parts[1:]}
            missing = []
            if is_https and "secure" not in attrs:
                missing.append("Secure")
            if "httponly" not in attrs:
                missing.append("HttpOnly")
            if not any(a.lower().startswith("samesite") for a in parts[1:]):
                missing.append("SameSite")
            if not missing:
                continue

            findings.append(Finding(
                vuln_type=f"Insecure cookie attributes on '{name}'",
                severity="Low",
                endpoint=url,
                description=f"The cookie '{name}' is missing the {', '.join(missing)} "
                            "attribute(s). Missing Secure lets it travel over HTTP, missing "
                            "HttpOnly lets scripts read it, and missing SameSite weakens CSRF "
                            "protection.",
                recommendation="Set cookies with Secure; HttpOnly; SameSite=Lax (or Strict) "
                               "for session and authentication cookies.",
                evidence=f"Set-Cookie: name '{name}' -> missing {', '.join(missing)}",
                confidence="confirmed",
            ))
        return findings

    def _check_disclosure(self, url, headers):
        findings = []
        for header in VERSION_HEADERS:
            value = headers.get(header)
            if not value or not any(ch.isdigit() for ch in value):
                continue  # Only flag values that reveal a version number
            findings.append(Finding(
                vuln_type=f"Server version disclosure via {header} header",
                severity="Low",
                endpoint=url,
                description="The response reveals the server or framework version. Attackers "
                            "use exact versions to look up known vulnerabilities for that "
                            "release.",
                recommendation="Remove or genericise the header, for example by setting "
                               "server_tokens off (Nginx) or ServerTokens Prod (Apache), "
                               "and removing X-Powered-By.",
                evidence=f"{header}: {value}",
                confidence="confirmed",
            ))
        return findings

    def _check_error_handling(self, url):
        # Request a path that almost certainly does not exist and inspect the response.
        # Only the status code and matched signature name are recorded.
        probe_url = urlparse(url)._replace(query="", fragment="").geturl().rstrip("/") + f"/vsh-probe-{uuid.uuid4().hex[:12]}"
        resp = self.request("GET", probe_url)
        body = resp.text.lower() if "text/html" in resp.headers.get("Content-Type", "") \
            or "text/plain" in resp.headers.get("Content-Type", "") else ""

        matched = next((s for s in ERROR_SIGNATURES if s in body), None)
        if matched:
            return [Finding(
                vuln_type="Verbose error messages reveal internal details",
                severity="Medium",
                endpoint=probe_url,
                description="An error page exposes debugging or stack-trace information. "
                            "This can reveal file paths, framework versions, and database "
                            "details that help an attacker plan further attacks.",
                recommendation="Disable debug mode in production and serve generic error "
                               "pages. Log full details server-side only.",
                evidence=f"HTTP {resp.status_code} for a missing path, with a debug marker "
                         f"('{matched}') in the response.",
                confidence="confirmed",
            )]
        if resp.status_code >= 500:
            return [Finding(
                vuln_type="Server error on invalid request",
                severity="Low",
                endpoint=probe_url,
                description="A request for a non-existent path caused a server error. "
                            "Error handling may leak information, which needs manual review.",
                recommendation="Return a 404 for unknown paths and a generic 500 page for "
                               "unhandled errors.",
                evidence=f"HTTP {resp.status_code} for a non-existent path.",
                confidence="potential",
            )]
        return []
