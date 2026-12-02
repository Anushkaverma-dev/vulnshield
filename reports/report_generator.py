import csv
import io
from collections import Counter
from html import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

SEVERITY_ORDER = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Informational": 5}
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _text(value):
    """Convert a value to escaped text safe for ReportLab's Paragraph markup."""
    return escape("" if value is None else str(value))


def _score_label(score):
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 50:
        return "Needs Improvement"
    if score >= 25:
        return "Poor"
    return "Critical Risk"


def _csv_safe(value):
    """Stop spreadsheet formula injection by prefixing risky cells with an apostrophe."""
    text = "" if value is None else str(value)
    if text.startswith(CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def build_csv(scan, findings):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "scan_id", "target_url", "vuln_type", "severity", "confidence",
        "endpoint", "description", "evidence", "recommendation", "detected_at",
    ])
    for f in findings:
        row = [
            scan["id"], scan["target_url"], f["vuln_type"], f["severity"],
            f["confidence"], f["endpoint"], f["description"], f["evidence"],
            f["recommendation"], f["detected_at"],
        ]
        writer.writerow([_csv_safe(v) for v in row])
    return buf.getvalue().encode("utf-8")


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(18 * mm, 10 * mm, "VULNSHIELD | Authorized testing only | Indicative score, not an official OWASP rating")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(scan, findings):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm,
                            title=f"VULNSHIELD Scan {scan['id']} Report")
    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    heading = styles["Heading2"]
    small = ParagraphStyle("small", parent=body, fontSize=9, leading=12)
    label_style = ParagraphStyle("label", parent=small, fontName="Helvetica-Bold")

    story = [
        Paragraph("VULNSHIELD Security Assessment Report", styles["Title"]),
        Paragraph(f"<b>Scan ID:</b> {_text(scan['id'])}", body),
        Paragraph(f"<b>Target:</b> {_text(scan['target_url'])}", body),
        Paragraph(f"<b>Scan started:</b> {_text(scan['started_at'] or scan['created_at'])}", body),
        Paragraph(f"<b>Scan status:</b> {_text(scan['status'])}", body),
    ]

    score = scan["security_score"]
    score_text = "not available" if score is None else f"{score} / 100 ({_score_label(score)})"
    story.append(Paragraph(f"<b>Overall security score:</b> {_text(score_text)}", body))

    story.append(Paragraph("Executive summary", heading))
    counts = Counter(f["severity"] for f in findings)
    if findings:
        summary = (f"This scan recorded {len(findings)} finding(s). Findings are grouped by severity "
                   "below, and each includes evidence and a recommended fix. Potential findings "
                   "were detected by black-box HTTP testing and should be verified manually.")
    else:
        summary = "No findings were recorded for this scan."
    story.append(Paragraph(_text(summary), body))
    story.append(Spacer(1, 6))

    breakdown = [["Severity", "Count"]] + [[s, str(counts.get(s, 0))] for s in SEVERITY_ORDER]
    table = Table(breakdown, colWidths=[60 * mm, 30 * mm], hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
    ]))
    story.extend([table, Spacer(1, 10)])

    story.append(Paragraph("Detailed findings", heading))
    if not findings:
        story.append(Paragraph("No findings to display.", body))

    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    for index, f in enumerate(ordered, start=1):
        story.append(Paragraph(f"{index}. {_text(f['vuln_type'])}", styles["Heading3"]))
        rows = [
            ("Severity", f["severity"]),
            ("Confidence", f["confidence"]),
            ("Affected endpoint", f["endpoint"]),
            ("Description", f["description"]),
            ("Evidence", f["evidence"]),
            ("Recommended fix", f["recommendation"]),
            ("Detected at", f["detected_at"]),
        ]
        data = [[Paragraph(_text(k), label_style), Paragraph(_text(v), small)] for k, v in rows]
        detail = Table(data, colWidths=[38 * mm, 127 * mm], hAlign="LEFT")
        detail.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ]))
        story.extend([detail, Spacer(1, 8)])

    story.append(Paragraph("Conclusion", heading))
    story.append(Paragraph(
        "This report reflects the checks performed by VULNSHIELD at the time of the scan. "
        "It is a project-specific assessment and does not replace a professional penetration test.",
        body,
    ))

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()
