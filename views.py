from flask import Blueprint, render_template

pages_bp = Blueprint("pages", __name__)


@pages_bp.get("/")
def landing():
    return render_template("index.html", active="home")


@pages_bp.get("/dashboard")
def dashboard_page():
    return render_template("dashboard.html", active="dashboard")


@pages_bp.get("/scan")
def scan_page():
    return render_template("scan.html", active="scan")


@pages_bp.get("/scan/<int:scan_id>")
def progress_page(scan_id):
    return render_template("progress.html", active="scan", scan_id=scan_id)


@pages_bp.get("/reports")
def reports_page():
    return render_template("reports.html", active="reports")
