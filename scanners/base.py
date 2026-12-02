import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import requests

from config import Config
from security.url_guard import UnsafeTargetError, validate_url

MAX_REDIRECTS = 5


class ScanCancelled(Exception):
    """The user cancelled the scan."""


class BudgetExceeded(Exception):
    """The per-scan request cap was reached."""


class ScanBudget:
    def __init__(self, limit=Config.MAX_REQUESTS_PER_SCAN):
        self.limit = limit
        self.used = 0

    def remaining(self):
        return self.limit - self.used


@dataclass
class Finding:
    vuln_type: str
    severity: str            # Critical, High, Medium, Low, Informational
    endpoint: str
    description: str
    recommendation: str
    evidence: str = ""
    confidence: str = "potential"   # "confirmed" or "potential"
    extra: dict = field(default_factory=dict)


class BaseScanner:
    name = "base"
    label = "Base Scanner"

    def __init__(self, target_url, budget, is_cancelled=lambda: False):
        self.target_url = target_url
        self.budget = budget
        self.is_cancelled = is_cancelled
        self.session = requests.Session()
        self.session.headers["User-Agent"] = Config.USER_AGENT

    def request(self, method, url, **kwargs):
        """
        Send one HTTP request with safety checks:
        cancellation, request budget, rate limiting, and
        SSRF validation on every redirect hop.
        """
        if self.is_cancelled():
            raise ScanCancelled()

        current = url
        for _ in range(MAX_REDIRECTS + 1):
            validate_url(current)
            if self.budget.remaining() <= 0:
                raise BudgetExceeded()

            time.sleep(Config.REQUEST_DELAY)
            self.budget.used += 1
            resp = self.session.request(
                method,
                current,
                allow_redirects=False,
                timeout=Config.REQUEST_TIMEOUT,
                **kwargs,
            )
            if resp.is_redirect and "Location" in resp.headers:
                current = urljoin(current, resp.headers["Location"])
                continue
            return resp

        raise UnsafeTargetError("Too many redirects")

    def run(self):
        """Each scanner returns a list of Finding objects."""
        raise NotImplementedError
