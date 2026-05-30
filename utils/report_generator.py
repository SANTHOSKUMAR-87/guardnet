import os
import textwrap
from datetime import datetime

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
except Exception:  # pragma: no cover - dependency fallback
    colors = None


def generate_pdf_report(scan, report_folder):
    """Generate a downloadable security report for a scan."""
    os.makedirs(report_folder, exist_ok=True)
    filename = f"guardnet_report_{scan.id}_{datetime.utcnow().strftime('%Y%m%d%H%M%S')}.pdf"
    path = os.path.join(report_folder, filename)
    results = scan.results

    if colors is None:
        # Minimal fallback keeps report generation usable in constrained environments.
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(f"GuardNet Security Assessment\nTarget: {scan.target_url}\nScore: {scan.score}/100\n\n")
            for check in results.get("checks", []):
                handle.write(f"{check['name']} [{check['severity']}] - {check['status']}\n{check['recommendation']}\n\n")
        return filename

    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(path, pagesize=letter, title="GuardNet Security Assessment")
    story = [
        Paragraph("GuardNet Security Assessment Report", styles["Title"]),
        Paragraph(f"Target: {scan.target_url}", styles["Normal"]),
        Paragraph(f"Score: {scan.score}/100 - {scan.status}", styles["Heading2"]),
        Spacer(1, 12),
    ]

    rows = [["Finding", "Severity", "Status", "Recommendation"]]
    for check in results.get("checks", []):
        rows.append(
            [
                Paragraph(check["name"], styles["BodyText"]),
                check["severity"],
                check["status"],
                Paragraph("<br/>".join(textwrap.wrap(check["recommendation"], 58)), styles["BodyText"]),
            ]
        )

    table = Table(rows, colWidths=[145, 70, 70, 245])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ]
        )
    )
    story.append(table)
    doc.build(story)
    return filename
