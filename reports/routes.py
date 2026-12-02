from flask import Blueprint, Response, current_app, jsonify

from database.db import get_connection
from reports.report_generator import build_csv, build_pdf

reports_bp = Blueprint("reports", __name__)


def _load_scan(scan_id):
    db = get_connection(current_app.config["DATABASE_PATH"])
    try:
        scan = db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if scan is None:
            return None, None
        rows = db.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)
        ).fetchall()
        return dict(scan), [dict(r) for r in rows]
    finally:
        db.close()


@reports_bp.get("/api/scans/<int:scan_id>/export.csv")
def export_csv(scan_id):
    scan, findings = _load_scan(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found"}), 404
    data = build_csv(scan, findings)
    return Response(
        data,
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="vulnshield-scan-{scan_id}.csv"'},
    )


@reports_bp.get("/api/scans/<int:scan_id>/report.pdf")
def export_pdf(scan_id):
    scan, findings = _load_scan(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found"}), 404
    data = build_pdf(scan, findings)
    return Response(
        data,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="vulnshield-report-{scan_id}.pdf"'},
    )
