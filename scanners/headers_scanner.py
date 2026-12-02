from urllib.parse import urlparse

from scanners.base import BaseScanner, Finding

HSTS_MIN_MAX_AGE = 15552000  # 180 days, a common minimum for HSTS

# header name -> (severity, risk explanation, recommendation)
MISSING_HEADER_RULES = {
    "Content-Security-Policy": (
        "Medium",
        "Without a Content-Security-Policy, the browser does not restrict where scripts, "
        "styles, and frames can load from. This makes injected XSS payloads easier to run.",
        "Add a CSP such as: default-src 'self'; script-src 'self'; object-src 'none'; "
        "frame-ancestors 'none'.",
    ),
    "X-Content-Type-Options": (
        "Low",
        "Without nosniff, browsers may guess a response's MIME type and execute content "
        "served as something else, such as an uploaded file.",
        "Send 'X-Content-Type-Options: nosniff' on all responses.",
    ),
    "X-Frame-Options": (
        "Low",
        "Without frame restrictions, other sites can embed this page in an iframe and trick "
        "users into clicking hidden controls (clickjacking).",
        "Send 'X-Frame-Options: DENY' or use CSP frame-ancestors instead.",
    ),
    "Referrer-Policy": (
        "Low",
        "Without a Referrer-Policy, browsers may send full URLs, including query strings, "
        "to other sites, which can leak tokens or internal paths.",
        "Send 'Referrer-Policy: strict-origin-when-cross-origin'.",
    ),
    "Permissions-Policy": (
        "Informational",
        "Without a Permissions-Policy, the page may allow embedded content to use sensitive "
        "browser features such as camera, microphone, and geolocation.",
        "Disable unused features, for example: camera=(), microphone=(), geolocation=().",
    ),
}


def _parse_max_age(value):
    for part in value.split(";"):
        key, _, val = part.strip().partition("=")
        if key.lower() == "max-age":
            try:
                return int(val)
            except ValueError:
                return None
    return None


class HeadersScanner(BaseScanner):
    name = "headers"
    label = "Security Headers Analysis"

    def run(self):
        resp = self.request("GET", self.target_url)
        endpoint = resp.url
        headers = {k.lower(): v for k, v in resp.headers.items()}
        is_https = urlparse(endpoint).scheme == "https"
        findings = []

        # 1. Missing headers
        for header, (severity, risk, fix) in MISSING_HEADER_RULES.items():
            if header.lower() not in headers:
                findings.append(Finding(
                    vuln_type=f"Missing {header} header",
                    severity=severity,
                    endpoint=endpoint,
                    description=risk,
                    recommendation=fix,
                    evidence=f"The response from {endpoint} did not include {header}.",
                    confidence="confirmed",
                ))

        # 2. HSTS applies only over HTTPS
        if is_https:
            hsts = headers.get("strict-transport-security")
            if hsts is None:
                findings.append(Finding(
                    vuln_type="Missing Strict-Transport-Security header",
                    severity="Medium",
                    endpoint=endpoint,
                    description="Without HSTS, browsers may connect over plain HTTP on first "
                                "visit or after a downgrade, exposing session cookies to "
                                "network attackers.",
                    recommendation="Send 'Strict-Transport-Security: max-age=31536000; "
                                   "includeSubDomains'.",
                    evidence=f"The HTTPS response from {endpoint} did not include HSTS.",
                    confidence="confirmed",
                ))
            else:
                max_age = _parse_max_age(hsts)
                if max_age is None or max_age < HSTS_MIN_MAX_AGE:
                    findings.append(Finding(
                        vuln_type="Weak Strict-Transport-Security policy",
                        severity="Low",
                        endpoint=endpoint,
                        description="The HSTS max-age is missing or shorter than 180 days, "
                                    "so the browser forgets the HTTPS requirement too soon.",
                        recommendation="Use max-age of at least 15552000, preferably 31536000.",
                        evidence=f"Strict-Transport-Security: {hsts}",
                        confidence="confirmed",
                    ))

        # 3. Weak CSP directives
        csp = headers.get("content-security-policy")
        if csp:
            tokens = csp.replace(";", " ").split()
            weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'", "*") if t in tokens]
            if weak:
                findings.append(Finding(
                    vuln_type="Weak Content-Security-Policy",
                    severity="Low",
                    endpoint=endpoint,
                    description="The CSP contains permissive values (" + ", ".join(weak) + "), "
                                "which weakens protection against XSS.",
                    recommendation="Remove unsafe-inline, unsafe-eval, and wildcard sources. "
                                   "Use nonces or hashes for required inline scripts.",
                    evidence=f"Content-Security-Policy: {csp}",
                    confidence="confirmed",
                ))

        # 4. Weak X-Frame-Options value
        xfo = headers.get("x-frame-options")
        if xfo and xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
            findings.append(Finding(
                vuln_type="Weak X-Frame-Options value",
                severity="Low",
                endpoint=endpoint,
                description="X-Frame-Options is set to a value that browsers do not enforce "
                            "consistently.",
                recommendation="Use 'DENY' or 'SAMEORIGIN'.",
                evidence=f"X-Frame-Options: {xfo}",
                confidence="confirmed",
            ))

        # 5. Weak X-Content-Type-Options value
        xcto = headers.get("x-content-type-options")
        if xcto and xcto.strip().lower() != "nosniff":
            findings.append(Finding(
                vuln_type="Weak X-Content-Type-Options value",
                severity="Low",
                endpoint=endpoint,
                description="X-Content-Type-Options is present but not set to 'nosniff'.",
                recommendation="Set the value to exactly 'nosniff'.",
                evidence=f"X-Content-Type-Options: {xcto}",
                confidence="confirmed",
            ))

        return findings
