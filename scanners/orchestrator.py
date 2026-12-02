import sys

from config import Config
from database.db import get_connection, utcnow
from scanners.additional_checks import AdditionalChecksScanner
from scanners.base import BudgetExceeded, ScanBudget, ScanCancelled
from scanners.csrf_scanner import CSRFScanner
from scanners.directory_scanner import DirectoryScanner
from scanners.headers_scanner import HeadersScanner
from scanners.sql_injection import SQLInjectionScanner
from scanners.xss_scanner import XSSScanner
from security.url_guard import UnsafeTargetError, validate_url

MODULE_REGISTRY = {
    "sqli": SQLInjectionScanner,
    "headers": HeadersScanner,
    "directory": DirectoryScanner,
    "xss": XSSScanner,
    "csrf": CSRFScanner,
    "additional": AdditionalChecksScanner,
}

SEVERITY_WEIGHTS = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Informational": 0}
MAX_PENALTY_PER_MODULE = 25  # one Critical finding in a module is the worst case for that module


def create_scan(db_path, target_url, modules):
    """Validate the target and create a pending scan row. Returns the scan ID."""
    validate_url(target_url)
    selected = [m for m in modules if m in MODULE_REGISTRY]
    if not selected:
        raise ValueError("No valid scanner modules selected")

    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO scans (target_url, modules, status, created_at) VALUES (?, ?, ?, ?)",
            (target_url, ",".join(selected), "pending", utcnow()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def calculate_score(severities, modules_completed):
    """
    Indicative 0-100 score. Each completed module can deduct up to 25 points,
    so the penalty is normalised by how many modules actually ran.
    This is a project-specific measure, not an official OWASP rating.
    """
    if modules_completed == 0:
        return None
    penalty = sum(SEVERITY_WEIGHTS.get(s, 0) for s in severities)
    max_penalty = MAX_PENALTY_PER_MODULE * modules_completed
    return round(100 * (1 - min(penalty, max_penalty) / max_penalty))


def _is_cancelled(db_path, scan_id):
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT status FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return row is None or row["status"] == "cancelled"
    finally:
        conn.close()


def _set_progress(conn, scan_id, module_label, progress, status):
    conn.execute(
        """
        INSERT INTO scan_progress (scan_id, current_module, progress, status, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(scan_id) DO UPDATE SET
            current_module = excluded.current_module,
            progress = excluded.progress,
            status = excluded.status,
            updated_at = excluded.updated_at
        """,
        (scan_id, module_label, progress, status, utcnow()),
    )
    conn.commit()


def _save_findings(conn, scan_id, findings):
    now = utcnow()
    conn.executemany(
        """
        INSERT INTO findings (scan_id, vuln_type, severity, confidence, endpoint,
                              description, evidence, recommendation, detected_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (scan_id, f.vuln_type, f.severity, f.confidence, f.endpoint,
             f.description, f.evidence, f.recommendation, now)
            for f in findings
        ],
    )
    conn.commit()


def _finish(conn, scan_id, status, score, progress, note):
    conn.execute(
        "UPDATE scans SET status = ?, security_score = ?, completed_at = ? WHERE id = ?",
        (status, score, utcnow(), scan_id),
    )
    conn.commit()
    _set_progress(conn, scan_id, note, progress, status)


def run_scan(db_path, scan_id):
    """Run every selected module for one scan. Intended to be called from a background thread."""
    conn = get_connection(db_path)
    try:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if scan is None:
            return

        target = scan["target_url"]
        modules = [m for m in scan["modules"].split(",") if m in MODULE_REGISTRY]

        conn.execute(
            "UPDATE scans SET status = 'running', started_at = ? WHERE id = ?",
            (utcnow(), scan_id),
        )
        conn.commit()

        try:
            validate_url(target)  # re-check at run time in case DNS has changed
        except UnsafeTargetError as exc:
            _finish(conn, scan_id, "failed", None, 0, f"Target rejected: {exc}")
            return

        budget = ScanBudget()
        total = len(modules)
        severities = []
        completed = 0

        for index, name in enumerate(modules):
            if _is_cancelled(db_path, scan_id):
                _finish(conn, scan_id, "cancelled", None,
                        int(100 * index / total), "Cancelled by user")
                return

            scanner_cls = MODULE_REGISTRY[name]
            _set_progress(conn, scan_id, scanner_cls.label, int(100 * index / total), "running")

            if budget.remaining() <= 0:
                _set_progress(conn, scan_id, "Request limit reached, remaining modules skipped",
                              int(100 * index / total), "running")
                break

            scanner = scanner_cls(
                target, budget,
                is_cancelled=lambda: _is_cancelled(db_path, scan_id),
            )
            try:
                findings = scanner.run()
            except ScanCancelled:
                _finish(conn, scan_id, "cancelled", None,
                        int(100 * index / total), "Cancelled by user")
                return
            except BudgetExceeded:
                findings = []
            except Exception as exc:
                # Log the detail to the server console only; never store tracebacks in the DB
                print(f"[scan {scan_id}] module '{name}' failed: {exc}", file=sys.stderr)
                findings = []

            _save_findings(conn, scan_id, findings)
            severities.extend(f.severity for f in findings)
            completed += 1

        score = calculate_score(severities, completed)
        _finish(conn, scan_id, "completed", score, 100, "Scan complete")
    except Exception as exc:
        print(f"[scan {scan_id}] orchestrator error: {exc}", file=sys.stderr)
        _finish(conn, scan_id, "failed", None, 0, "Scan failed due to an internal error")
    finally:
        conn.close()
