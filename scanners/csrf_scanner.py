from urllib.parse import urljoin

from bs4 import BeautifulSoup

from scanners.base import BaseScanner, Finding

# Common anti-CSRF token field names across frameworks
TOKEN_NAME_HINTS = (
    "csrf", "xsrf", "_token", "authenticity_token",
    "csrfmiddlewaretoken", "__requestverificationtoken", "anti-forgery",
)
MAX_FORMS = 20


class CSRFScanner(BaseScanner):
    name = "csrf"
    label = "CSRF Vulnerability Scanning"

    def run(self):
        page = self.request("GET", self.target_url)
        if "text/html" not in page.headers.get("Content-Type", ""):
            return []

        soup = BeautifulSoup(page.text, "html.parser")
        forms = soup.find_all("form")[:MAX_FORMS]
        samesite_protected = self._cookies_have_samesite(page)

        findings = []
        for form in forms:
            method = (form.get("method") or "get").lower()
            if method != "post":
                continue  # Only state-changing (POST) forms need CSRF protection

            action = urljoin(page.url, form.get("action") or page.url)
            if self._has_token(form):
                continue  # Token present; server-side validation is not verified here

            if samesite_protected:
                severity = "Low"
                description = ("A POST form has no anti-CSRF token field. Session cookies "
                               "use SameSite, which blocks most cross-site submissions, "
                               "but defence-in-depth still requires a token.")
            else:
                severity = "Medium"
                description = ("A POST form has no anti-CSRF token field and the response "
                               "sets no SameSite cookie attribute. An attacker's page could "
                               "make a logged-in user's browser submit this form.")

            findings.append(Finding(
                vuln_type="Possible missing CSRF protection on POST form",
                severity=severity,
                endpoint=action,
                description=description,
                recommendation="Add a per-session anti-CSRF token to every state-changing "
                               "form and validate it on the server. Set session cookies with "
                               "SameSite=Lax or Strict, and verify the Origin or Referer "
                               "header on sensitive requests.",
                evidence=f"POST form to {action} with no hidden token field "
                         f"(checked names containing: {', '.join(TOKEN_NAME_HINTS[:4])}, ...).",
                confidence="potential",
            ))
        return findings

    def _has_token(self, form):
        for field in form.find_all("input"):
            if (field.get("type") or "").lower() != "hidden":
                continue
            name = (field.get("name") or "").lower()
            if any(hint in name for hint in TOKEN_NAME_HINTS):
                return True
        return False

    def _cookies_have_samesite(self, resp):
        set_cookies = resp.headers.get("Set-Cookie", "")
        if not set_cookies:
            return False
        lowered = set_cookies.lower()
        return "samesite=lax" in lowered or "samesite=strict" in lowered
