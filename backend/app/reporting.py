"""PDF security report: dashboard first, then one section per distinct issue."""
from __future__ import annotations

from collections import Counter
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape, quoteattr

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (CondPageBreak, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

from .remediation import guidance_for

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
INK, MUTED, LINE, SOFT = (colors.HexColor(c) for c in ("#14233b", "#5b6575", "#dde1e8", "#f5f6f8"))
ACCENT = colors.HexColor("#1f3a5f")  # corporate navy
TONE = {s: colors.HexColor(c) for s, c in zip(SEVERITIES, ("#7a1f2b", "#a63d40", "#8a7440", "#44688f", "#7d8594"))}
TARGET = {"CRITICAL": "24 hours", "HIGH": "7 days", "MEDIUM": "30 days", "LOW": "90 days", "INFO": "Review"}
RISK = {"CRITICAL": "Critical risk", "HIGH": "High risk", "MEDIUM": "Medium risk", "LOW": "Low risk", "INFO": "Informational only"}
WIDTH = A4[0] - 32 * mm - 12  # the page frame adds 6 pt padding on each side
EXAMPLES, APPENDIX_LIMIT, DETAIL_LIMIT = 5, 50, 40

BODY = ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=14, textColor=INK, spaceAfter=4)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=8, leading=11, spaceAfter=0)
NOTE = ParagraphStyle("note", parent=SMALL, textColor=MUTED)
TITLE = ParagraphStyle("title", parent=BODY, fontName="Helvetica-Bold", fontSize=22, leading=27, spaceAfter=2)
H1 = ParagraphStyle("h1", parent=BODY, fontName="Helvetica-Bold", fontSize=15, leading=19, spaceAfter=8)
H2 = ParagraphStyle("h2", parent=BODY, fontName="Helvetica-Bold", fontSize=11.5, leading=15, spaceAfter=3, spaceBefore=4)
HEAD = ParagraphStyle("head", parent=SMALL, fontName="Helvetica-Bold", textColor=colors.white)


def _text(value) -> str:
    return escape(str(value))


def _severity(finding: dict) -> str:
    value = str(finding.get("severity") or "INFO").upper()
    return value if value in SEVERITIES else "INFO"


def _location(finding: dict) -> str:
    value = finding.get("url") or finding.get("file_path") or "Location not reported"
    return f"{value}:{finding['line']}" if finding.get("line") and not finding.get("url") else str(value)


def _link(value: str, limit: int = 105) -> str:
    label = value if len(value) <= limit else value[: limit - 1] + "…"
    if value.startswith(("http://", "https://")):
        return f'<a href={quoteattr(value)} color="#2c5282">{_text(label)}</a>'
    return _text(label)


def group_findings(findings: list[dict]) -> list[dict]:
    """One issue per distinct problem, worst and most widespread first."""
    groups: dict[tuple, list[dict]] = {}
    for f in findings:
        category = f.get("category") or "OTHER"
        if category == "SCA" and f.get("package"):
            key = (category, f["package"], f.get("installed_version"))
        elif category == "DAST":
            key = (category, f.get("rule_id"), f.get("title"))
        else:
            key = (category, f.get("scanner"), f.get("rule_id") or f.get("title"))
        groups.setdefault(key, []).append(f)

    issues = []
    for key, items in groups.items():
        worst = min(items, key=lambda f: SEVERITIES.index(_severity(f)))
        owner, why, steps = guidance_for(worst)
        title = worst.get("title") or "Finding"
        if key[0] == "SCA" and worst.get("package"):
            title = f"Vulnerable dependency: {worst['package']} {worst.get('installed_version') or ''}".strip()
        references = [r.strip() for f in items for r in (f.get("references") or []) if r]
        issues.append({
            "title": title, "severity": _severity(worst), "count": len(items),
            "locations": list(dict.fromkeys(_location(f) for f in items)),
            "owner": owner, "why": why, "steps": steps,
            "description": str(worst.get("description") or ""),
            "reference": references[0].split()[0] if references and references[0].split() else "",
            "cves": list(dict.fromkeys(str(f["cve"]) for f in items if f.get("cve")))[:8],
        })
    issues.sort(key=lambda i: (SEVERITIES.index(i["severity"]), -len(i["locations"]), i["title"]))
    for number, issue in enumerate(issues, 1):
        issue["id"] = f"SEC-{number:02d}"
    return issues


def _table(rows, widths, header=True, extra=()):
    table = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), .5, LINE),
             ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
             ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6)]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), ACCENT))
    table.setStyle(TableStyle(style + list(extra)))
    return table


def _badge(severity: str) -> Paragraph:
    return Paragraph(f'<font color="{TONE[severity].hexval().replace("0x", "#")}"><b>{severity}</b></font>', SMALL)


def _kpis(cards) -> Table:
    gap = 3 * mm
    width = (WIDTH - gap * (len(cards) - 1)) / len(cards)
    drawing = Drawing(WIDTH, 25 * mm)
    for index, (label, value, note, tone) in enumerate(cards):
        x = index * (width + gap)
        drawing.add(Rect(x, 0, width, 25 * mm, rx=6, ry=6, fillColor=SOFT, strokeColor=None))
        drawing.add(Rect(x, 0, 2.5, 25 * mm, fillColor=tone, strokeColor=None))
        drawing.add(String(x + 9, 18 * mm, label.upper(), fontName="Helvetica-Bold", fontSize=6.8, fillColor=MUTED))
        drawing.add(String(x + 9, 8.5 * mm, f"{value:,}", fontName="Helvetica-Bold", fontSize=21, fillColor=tone))
        drawing.add(String(x + 9, 3.5 * mm, note, fontName="Helvetica", fontSize=6.8, fillColor=MUTED))
    return drawing


def _bars(rows) -> Drawing:
    """Horizontal bar chart from (label, value, colour) rows."""
    step = 7 * mm
    drawing = Drawing(WIDTH, step * len(rows))
    top = max((value for _, value, _ in rows), default=0) or 1
    track = WIDTH - 52 * mm
    for index, (label, value, tone) in enumerate(rows):
        y = step * (len(rows) - index - 1) + 2 * mm
        drawing.add(String(0, y + 1, label, fontName="Helvetica", fontSize=8.5, fillColor=INK))
        drawing.add(Rect(34 * mm, y, track, 3.2 * mm, rx=3, ry=3, fillColor=SOFT, strokeColor=None))
        if value:
            drawing.add(Rect(34 * mm, y, max(2, track * value / top), 3.2 * mm, rx=2, ry=2, fillColor=tone, strokeColor=None))
        drawing.add(String(WIDTH, y + 1, f"{value:,}", fontName="Helvetica-Bold", fontSize=8.5, fillColor=INK, textAnchor="end"))
    return drawing


def _dashboard(project, revision, scan_results, findings, issues, created, notice):
    by_severity = Counter(_severity(f) for f in findings)
    worst = next((s for s in SEVERITIES if by_severity[s]), None)
    locations = len({_location(f) for f in findings})
    urgent = sum(1 for i in issues if i["severity"] in ("CRITICAL", "HIGH"))
    incomplete = [r for r in scan_results if r.get("status") != "completed"]
    rating = RISK[worst] if worst else "No findings reported"
    if not worst and incomplete:
        rating = "Result incomplete"

    story = [Paragraph("Security Assessment Report", TITLE),
             Paragraph(f"<b>{_text(project)}</b>", BODY),
             Paragraph(f"Scan date: {created} &nbsp;·&nbsp; Revision: {_text(revision or 'not provided')} "
                       f"&nbsp;·&nbsp; Confidential", NOTE), Spacer(1, 4 * mm)]
    if notice:
        story.append(_table([[Paragraph(f"<b>{_text(notice)}</b>", BODY)]], [WIDTH], header=False,
                            extra=[("BACKGROUND", (0, 0), (-1, -1), SOFT)]))
        story.append(Spacer(1, 3 * mm))
    tone = TONE[worst] if worst else MUTED
    banner = Paragraph(f'<font color="{tone.hexval().replace("0x", "#")}" size="13"><b>Overall rating: {rating}</b></font><br/>'
                       f'<font>{urgent} issue(s) need action first. '
                       f'{len(issues)} distinct issue(s) explain all {len(findings):,} results.</font>', BODY)
    story += [_table([[banner]], [WIDTH], header=False, extra=[("BACKGROUND", (0, 0), (-1, -1), SOFT),
                                                           ("LINEBEFORE", (0, 0), (0, -1), 4, tone)]),
              Spacer(1, 4 * mm),
              _kpis([("Distinct issues", len(issues), "problems to fix", ACCENT),
                     ("Fix first", urgent, "critical + high issues", TONE["HIGH"]),
                     ("Total results", len(findings), "all scanner alerts", ACCENT),
                     ("Locations", locations, "pages or files", ACCENT)]),
              Spacer(1, 5 * mm), Paragraph("Results by severity", H2),
              _bars([(s.title(), by_severity[s], TONE[s]) for s in SEVERITIES])]
    owners = Counter(i["owner"] for i in issues)
    if owners:
        story += [Spacer(1, 3 * mm), Paragraph("Issues by responsible team (suggested)", H2),
                  _bars([(name, count, ACCENT) for name, count in owners.most_common()])]
    rows = [[Paragraph(h, HEAD) for h in ("Scanner", "Status", "Results", "Duration")]]
    for r in scan_results:
        status = str(r.get("status", "unknown"))
        rows.append([Paragraph(_text(r.get("scanner", "—")), SMALL),
                     Paragraph(_text(status.title()) if status == "completed" else f'<font color="#b3261e"><b>{_text(status.title())}</b></font>', SMALL),
                     Paragraph(f"{len(r.get('findings', [])):,}", SMALL),
                     Paragraph(f"{r.get('duration_seconds') or 0:.0f} s", SMALL)])
    story += [Spacer(1, 3 * mm), Paragraph("Scan coverage", H2),
              _table(rows, [WIDTH * .4, WIDTH * .25, WIDTH * .18, WIDTH * .17])]
    if incomplete:
        story.append(Paragraph("<b>Warning:</b> at least one scanner did not finish. Some problems may be missing from this report.", BODY))
    return story


def _action_plan(issues):
    story = [Paragraph("Action plan", H1),
             Paragraph("Work from the top. Target times are suggestions; follow your own policy if it differs.", NOTE),
             Spacer(1, 3 * mm)]
    rows = [[Paragraph(h, HEAD) for h in ("ID", "Issue", "Severity", "Places", "Team", "Target")]]
    for i in issues:
        rows.append([Paragraph(f'<a href="#{i["id"]}" color="#2c5282">{i["id"]}</a>', SMALL),
                     Paragraph(_text(i["title"]), SMALL), _badge(i["severity"]),
                     Paragraph(f"{len(i['locations']):,}", SMALL), Paragraph(i["owner"], SMALL),
                     Paragraph(TARGET[i["severity"]], SMALL)])
    story.append(_table(rows, [15 * mm, WIDTH - 101 * mm, 20 * mm, 14 * mm, 33 * mm, 19 * mm]))
    return story


def _issue(issue):
    head = [Paragraph(f'<a name="{issue["id"]}"/>{issue["id"]} &nbsp; {_text(issue["title"])}', H2),
            Paragraph(f'<font color="{TONE[issue["severity"]].hexval().replace("0x", "#")}"><b>{issue["severity"]}</b></font>'
                      f' &nbsp;·&nbsp; {len(issue["locations"]):,} place(s) &nbsp;·&nbsp; {issue["owner"]}'
                      f' &nbsp;·&nbsp; Target: {TARGET[issue["severity"]]}', NOTE),
            Spacer(1, 2 * mm), Paragraph(f"<b>Why it matters.</b> {_text(issue['why'])}", BODY),
            Paragraph("<b>How to fix</b>", BODY)]
    head += [Paragraph(f"{n}. {_text(step)}", BODY, ) for n, step in enumerate(issue["steps"], 1)]
    story = [CondPageBreak(60 * mm), KeepTogether(head)]
    detail = issue["description"]
    if detail:
        detail = detail if len(detail) <= 320 else detail[:320].rsplit(" ", 1)[0] + "…"
        story.append(Paragraph(f"<b>Scanner note:</b> {_text(detail)}", NOTE))
    if issue["cves"]:
        story.append(Paragraph(f"<b>CVE:</b> {_text(', '.join(issue['cves']))}", NOTE))
    shown = issue["locations"][:EXAMPLES]
    story += [Spacer(1, 2 * mm), Paragraph("<b>Where (examples)</b>" if len(issue["locations"]) > len(shown) else "<b>Where</b>", SMALL)]
    story += [Paragraph(f"• {_link(value)}", SMALL) for value in shown]
    if len(issue["locations"]) > len(shown):
        story.append(Paragraph(f"+ {len(issue['locations']) - len(shown):,} more, see the appendix.", NOTE))
    if issue["reference"].startswith("http"):
        story.append(Paragraph(f"<b>Reference:</b> {_link(issue['reference'])}", NOTE))
    story.append(Spacer(1, 6 * mm))
    return story


def build_security_report(project: str, revision: str, scan_results: list[dict],
                          created_at: str | None = None, notice: str | None = None) -> bytes:
    findings = [f for r in scan_results for f in r.get("findings", [])]
    issues = group_findings(findings)
    try:
        created = datetime.fromisoformat(created_at).strftime("%d %b %Y, %H:%M UTC") if created_at else "not recorded"
    except ValueError:
        created = str(created_at)

    story = _dashboard(project, revision, scan_results, findings, issues, created, notice)
    if issues:
        story += [PageBreak()] + _action_plan(issues) + [PageBreak(), Paragraph("How to fix each issue", H1)]
        for issue in issues[:DETAIL_LIMIT]:
            story += _issue(issue)
        if len(issues) > DETAIL_LIMIT:
            story.append(Paragraph(f"Issues after {issues[DETAIL_LIMIT - 1]['id']} are listed in the action plan and appendix.", NOTE))
        long_lists = [i for i in issues if len(i["locations"]) > EXAMPLES or issues.index(i) >= DETAIL_LIMIT]
        if long_lists:
            story += [PageBreak(), Paragraph("Appendix: affected places", H1)]
            for i in long_lists:
                story += [CondPageBreak(25 * mm), Paragraph(f"{i['id']} &nbsp; {_text(i['title'])}", H2)]
                story += [Paragraph(f"• {_link(value)}", SMALL) for value in i["locations"][:APPENDIX_LIMIT]]
                if len(i["locations"]) > APPENDIX_LIMIT:
                    story.append(Paragraph(f"+ {len(i['locations']) - APPENDIX_LIMIT:,} more. The SARIF export has the full list.", NOTE))
    story += [Spacer(1, 6 * mm), CondPageBreak(40 * mm), Paragraph("After fixing", H2),
              Paragraph("Run the same scan again and check that each issue is gone. If a result is a false positive or an "
                        "accepted risk, record who decided it, why, and until when.", BODY),
              Paragraph("Limits of this report", H2),
              Paragraph("Automated results need to be confirmed by a person. A scan can miss problems, especially pages behind a "
                        "login. This report is not a penetration test or a proof that the application is secure.", BODY)]

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFillColor(ACCENT)
        canvas.rect(0, A4[1] - 3 * mm, A4[0], 3 * mm, stroke=0, fill=1)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(16 * mm, 8 * mm, "Sentinel · Confidential security report")
        canvas.drawRightString(A4[0] - 16 * mm, 8 * mm, f"Page {document.page}")
        canvas.restoreState()

    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=13 * mm,
                            bottomMargin=15 * mm, title=f"Security assessment - {project}")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
