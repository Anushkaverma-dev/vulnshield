import threading

from flask import Flask, g, jsonify,render_template,request
from werkzeug.exceptions import HTTPException

from config import Config
from database.db import get_connection, init_db
from scanners.orchestrator import MODULE_REGISTRY, create_scan, run_scan
from security.url_guard import UnsafeTargetError

MAX_ACTIVE_SCANS = 2
MAX_LIST_LIMIT = 100
PAGE_CSP = (
    "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)


def error(status, message):
    return jsonify({"error": message}), status


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    init_db(app.config["DATABASE_PATH"])

    def get_db():
        if "db" not in g:
            g.db = get_connection(app.config["DATABASE_PATH"])
        return g.db

    @app.teardown_appcontext
    def close_db(exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if request.path.startswith("/api/"):
            resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        else:
            resp.headers["Content-Security-Policy"] = PAGE_CSP
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.before_request
    def require_json_for_writes():
        # Browsers cannot send a cross-site JSON body without a CORS preflight,
        # so requiring application/json blocks classic CSRF against this API.
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not request.is_json:
            return error(415, "Requests that change data must send JSON")

    @app.errorhandler(HTTPException)
    def handle_http_error(exc):
        if request.path.startswith("/api/"):
            return error(exc.code, exc.description)
        return render_template("error.html", code=exc.code, message=exc.name), exc.code
    @app.errorhandler(Exception)
    def handle_unexpected(exc):
        app.logger.exception("Unhandled error")
        return error(500, "Internal server error")

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok"})

    @app.get("/api/modules")
    def modules():
        return jsonify({"modules": list(MODULE_REGISTRY)})

    @app.post("/api/scans")
    def start_scan():
        data = request.get_json(silent=True) or {}
        target = data.get("target_url")
        modules = data.get("modules") or list(MODULE_REGISTRY)

        if not isinstance(target, str) or not target.strip():
            return error(400, "target_url is required")
        if not isinstance(modules, list) or not all(isinstance(m, str) for m in modules):
            return error(400, "modules must be a list of module names")
        unknown = [m for m in modules if m not in MODULE_REGISTRY]
        if unknown:
            return error(400, "Unknown modules requested")

        active = get_db().execute(
            "SELECT COUNT(*) FROM scans WHERE status IN ('pending', 'running')"
        ).fetchone()[0]
        if active >= MAX_ACTIVE_SCANS:
            return error(429, "Too many active scans. Wait for one to finish.")

        try:
            scan_id = create_scan(app.config["DATABASE_PATH"], target.strip(), modules)
        except UnsafeTargetError as exc:
            return error(400, f"Target not allowed: {exc}")
        except ValueError as exc:
            return error(400, str(exc))

        threading.Thread(
            target=run_scan,
            args=(app.config["DATABASE_PATH"], scan_id),
            daemon=True,
        ).start()
        return jsonify({"id": scan_id, "status": "pending"}), 201

    @app.get("/api/scans")
    def list_scans():
        try:
            limit = min(max(int(request.args.get("limit", 50)), 1), MAX_LIST_LIMIT)
        except ValueError:
            return error(400, "limit must be a number")
        rows = get_db().execute(
            """SELECT id, target_url, modules, status, security_score,
                      created_at, started_at, completed_at
               FROM scans ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        return jsonify({"scans": [dict(r) for r in rows]})

    @app.get("/api/scans/<int:scan_id>")
    def get_scan(scan_id):
        db = get_db()
        scan = db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if scan is None:
            return error(404, "Scan not found")
        progress = db.execute(
            "SELECT current_module, progress, status, updated_at FROM scan_progress WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
        findings = db.execute(
            """SELECT id, vuln_type, severity, confidence, endpoint, description,
                      evidence, recommendation, detected_at
               FROM findings WHERE scan_id = ?
               ORDER BY CASE severity
                   WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3
                   WHEN 'Low' THEN 4 ELSE 5 END, id""",
            (scan_id,),
        ).fetchall()
        return jsonify({
            "scan": dict(scan),
            "progress": dict(progress) if progress else None,
            "findings": [dict(f) for f in findings],
        })

    @app.get("/api/scans/<int:scan_id>/progress")
    def scan_progress(scan_id):
        row = get_db().execute(
            "SELECT s.status AS scan_status, p.current_module, p.progress, p.status, p.updated_at "
            "FROM scans s LEFT JOIN scan_progress p ON p.scan_id = s.id WHERE s.id = ?",
            (scan_id,),
        ).fetchone()
        if row is None:
            return error(404, "Scan not found")
        return jsonify(dict(row))

    @app.post("/api/scans/<int:scan_id>/cancel")
    def cancel_scan(scan_id):
        db = get_db()
        row = db.execute("SELECT status FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return error(404, "Scan not found")
        if row["status"] not in ("pending", "running"):
            return error(409, f"Scan is already {row['status']}")
        db.execute(
            "UPDATE scans SET status = 'cancelled' WHERE id = ? AND status IN ('pending', 'running')",
            (scan_id,),
        )
        db.commit()
        return jsonify({"id": scan_id, "status": "cancelled"})

    @app.get("/api/stats")
    def stats():
        db = get_db()
        totals = db.execute(
            """SELECT COUNT(*) AS total_scans,
                      SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_scans,
                      AVG(CASE WHEN status = 'completed' THEN security_score END) AS average_score
               FROM scans"""
        ).fetchone()
        severity_rows = db.execute(
            "SELECT severity, COUNT(*) AS count FROM findings GROUP BY severity"
        ).fetchall()
        by_severity = {s: 0 for s in ("Critical", "High", "Medium", "Low", "Informational")}
        for row in severity_rows:
            by_severity[row["severity"]] = row["count"]
        recent = db.execute(
            "SELECT id, target_url, status, security_score, created_at FROM scans "
            "ORDER BY id DESC LIMIT 5"
        ).fetchall()
        return jsonify({
            "total_scans": totals["total_scans"],
            "completed_scans": totals["completed_scans"] or 0,
            "average_score": round(totals["average_score"]) if totals["average_score"] is not None else None,
            "total_findings": sum(by_severity.values()),
            "findings_by_severity": by_severity,
            "recent_scans": [dict(r) for r in recent],
        })

    from views import pages_bp
    app.register_blueprint(pages_bp)
    from reports.routes import reports_bp
    app.register_blueprint(reports_bp)
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=Config.DEBUG)
