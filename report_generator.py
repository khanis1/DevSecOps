"""Generate downloadable PDF scan-change reports."""
from __future__ import annotations
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether

def _as_dict(finding):
    return finding.to_dict() if hasattr(finding, "to_dict") else finding

def build_pdf(repository_url: str, revision: str, comparison: dict) -> bytes:
    buffer = BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=15*mm, leftMargin=15*mm,
                                 topMargin=15*mm, bottomMargin=15*mm, title="DevSecOps Security Change Report")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], alignment=TA_CENTER, spaceAfter=10))
    styles.add(ParagraphStyle(name="Finding", parent=styles["BodyText"], leading=13, spaceAfter=5))
    story = [
        Paragraph("DevSecOps Security Change Report", styles["ReportTitle"]),
        Paragraph(f"<b>Repository:</b> {escape(repository_url)}", styles["BodyText"]),
        Paragraph(f"<b>Revision:</b> {escape(revision or 'Unavailable')}", styles["BodyText"]),
        Spacer(1, 7*mm),
    ]
    summary = [["Classification", "Count"]] + [[name.title(), str(len(comparison.get(name, [])))]
                                                  for name in ("new", "resolved", "unchanged")]
    table = Table(summary, colWidths=[110*mm, 35*mm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))
    story.extend([table, Spacer(1, 7*mm)])
    for category in ("new", "resolved", "unchanged"):
        story.append(Paragraph(f"{category.title()} findings", styles["Heading2"]))
        entries = comparison.get(category, [])
        if not entries:
            story.append(Paragraph("No findings.", styles["BodyText"]))
            continue
        for finding in entries:
            item = _as_dict(finding)
            content = (
                f"<b>[{escape(str(item.get('severity', 'INFO')))}] {escape(str(item.get('finding_type', 'Finding')))}</b> "
                f"— {escape(str(item.get('file_path', '')))}:{escape(str(item.get('line_number', '')))}<br/>"
                f"{escape(str(item.get('message', '')))}<br/>"
                f"Match: {escape(str(item.get('match_value', '')))}"
            )
            story.append(KeepTogether([Paragraph(content, styles["Finding"]), Spacer(1, 1*mm)]))
    document.build(story)
    return buffer.getvalue()
