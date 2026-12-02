from urllib.parse import urljoin

from scanners.base import BaseScanner, Finding

# path -> (severity, description, recommendation)
SENSITIVE_PATHS = {
    "/.env": (
        "Critical",
        "A publicly readable .env file often contains database passwords, API keys, and "
        "secret keys.",
        "Block access to dotfiles at the web server and move secrets out of the web root.",
    ),
    "/.git/HEAD": (
        "High",
        "An exposed .git directory lets an attacker download source code, commit history, "
        "and sometimes credentials.",
        "Deny access to /.git and deploy without version-control metadata.",
    ),
    "/backup/": (
        "High",
        "A publicly listed or reachable backup directory may expose database dumps or old "
        "source code.",
        "Remove backups from the web root and restrict access to the directory.",
    ),
    "/config/": (
        "High",
        "Configuration directories can contain credentials and internal settings.",
        "Restrict access to configuration directories.",
    ),
    "/phpinfo.php": (
        "Medium",
        "phpinfo() pages reveal server version, module list, environment variables, and paths.",
        "Delete phpinfo pages from production servers.",
    ),
    "/admin/": (
        "Medium",
        "An admin interface reachable without restriction invites brute-force and "
        "credential-stuffing attacks.",
        "Restrict admin paths by IP allowlist or VPN, and enforce strong authentication.",
    ),
    "/uploads/": (
        "Low",
        "A reachable uploads directory may allow directory listing or expose user files.",
        "Disable directory listing and serve uploads with restrictive content types.",
    ),
    "/robots.txt": (
        "Informational",
        "robots.txt is publicly readable by design, but it can reveal paths the site owner "
        "wants hidden.",
        "Do not rely on robots.txt for secrecy. Protect the listed paths with access controls.",
    ),
    "/sitemap.xml": (
        "Informational",
        "sitemap.xml is publicly readable by design and lists the site's URLs.",
        "Confirm the sitemap does not list private or administrative pages.",
    ),
}

# Paths where a 200 response is only a potential issue, because catch-all
# pages can return 200 for everything.
INFORMATIONAL_PATHS = {"/robots.txt", "/sitemap.xml"}


class DirectoryScanner(BaseScanner):
    name = "directory"
    label = "Directory and File Exposure"

    def run(self):
        findings = []
        for path, (severity, risk, fix) in SENSITIVE_PATHS.items():
            url = urljoin(self.target_url, path)
            resp = self.request("GET", url)

            # Read the status and content type only; never store the body.
            if resp.status_code != 200:
                continue
            content_type = resp.headers.get("Content-Type", "")
            if "text/html" in content_type and path not in INFORMATIONAL_PATHS:
                # HTML 200 responses are often a generic error or landing page.
                confidence = "potential"
            else:
                confidence = "confirmed"

            findings.append(Finding(
                vuln_type=f"Publicly accessible {path}",
                severity=severity,
                endpoint=resp.url,
                description=risk,
                recommendation=fix,
                evidence=f"GET {resp.url} returned HTTP 200 (Content-Type: {content_type or 'unknown'}).",
                confidence=confidence,
            ))
        return findings
