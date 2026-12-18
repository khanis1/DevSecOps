"""Detailed multi-section PDF security assessment report."""
from __future__ import annotations
from io import BytesIO
from xml.sax.saxutils import escape
from collections import Counter
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether

def _p(text, style):
    return Paragraph(text, style)

def _finding_block(f, styles):
    title = f"{f.get('severity','INFO')} · {f.get('title','Finding')}"
    location = f.get("file_path") or f.get("url") or "Location unavailable"
    detail = (
        f"<b>Engine:</b> {escape(str(f.get('scanner','—')))} &nbsp; "
        f"<b>Category:</b> {escape(str(f.get('category','—')))}<br/>"
        f"<b>Location:</b> {escape(str(location))}"
        f"{(' · line '+str(f.get('line'))) if f.get('line') else ''}<br/>"
        f"<b>Rule / CVE:</b> {escape(str(f.get('rule_id') or f.get('cve') or '—'))}<br/>"
        f"<b>Package:</b> {escape(str(f.get('package') or '—'))} &nbsp; "
        f"<b>Installed:</b> {escape(str(f.get('installed_version') or '—'))} &nbsp; "
        f"<b>Fixed:</b> {escape(str(f.get('fixed_version') or '—'))}<br/>"
        f"{escape(str(f.get('description',''))[:1800])}"
    )
    return KeepTogether([Paragraph(escape(title), styles["FindingTitle"]),
                         Paragraph(detail, styles["BodySmall"]), Spacer(1, 3*mm)])

def build_security_report(project: str, revision: str, scan_results: list[dict]) -> bytes:
    findings = [f for r in scan_results for f in r.get("findings", [])]
    by_severity = Counter(f.get("severity","INFO") for f in findings)
    by_category = Counter(f.get("category","OTHER") for f in findings)
    by_engine = Counter(f.get("scanner","unknown") for f in findings)
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm,
                            topMargin=18*mm, bottomMargin=19*mm,
                            title="DevSecOps Security Assessment")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Cover", parent=styles["Title"], fontSize=25, leading=31,
                              textColor=colors.HexColor("#14213d"), alignment=TA_CENTER, spaceAfter=14))
    styles.add(ParagraphStyle(name="Sub", parent=styles["Normal"], fontSize=10, leading=15,
                              textColor=colors.HexColor("#53627a"), alignment=TA_CENTER))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading1"], fontSize=17,
                              textColor=colors.HexColor("#14213d"), spaceAfter=12))
    styles.add(ParagraphStyle(name="BodySmall", parent=styles["BodyText"], fontSize=9, leading=14, spaceAfter=8))
    styles.add(ParagraphStyle(name="FindingTitle", parent=styles["Heading3"], fontSize=10, leading=13,
                              textColor=colors.HexColor("#24395c"), spaceAfter=4))
    story = [Spacer(1,38*mm), Paragraph("SECURITY ASSESSMENT",styles["Cover"]),
        Paragraph("Application Security · Software Supply Chain · Dynamic Testing · Code Quality",styles["Sub"]),
        Spacer(1,24*mm), Paragraph(f"<b>Project:</b> {escape(project)}",styles["Sub"]),
        Paragraph(f"<b>Revision:</b> {escape(revision or 'Not provided')}",styles["Sub"]),
        Paragraph(f"<b>Findings:</b> {len(findings)}",styles["Sub"]),
        Paragraph(f"<b>Scanner jobs:</b> {len(scan_results)}",styles["Sub"]),
        Spacer(1,45*mm), Paragraph("CONFIDENTIAL · TECHNICAL SECURITY REPORT",styles["Sub"]), PageBreak()]

    # 01 Executive summary
    story += [Paragraph("01 · Executive summary",styles["Section"]),
        Paragraph("This assessment consolidates evidence produced by the configured security engines. It is intended to support engineering triage, remediation planning, and risk governance. A scanner finding is an indicator requiring validation; it is not automatically proof of exploitability.",styles["BodySmall"]),
        Paragraph(f"The assessment returned <b>{len(findings)}</b> normalized findings across <b>{len(scan_results)}</b> scanner jobs. "
                  f"Critical: <b>{by_severity['CRITICAL']}</b>; High: <b>{by_severity['HIGH']}</b>; "
                  f"Medium: <b>{by_severity['MEDIUM']}</b>; Low: <b>{by_severity['LOW']}</b>; "
                  f"Informational: <b>{by_severity['INFO']}</b>.",styles["BodySmall"]),
        Paragraph("Recommended executive action: validate all critical and high issues first, identify internet-facing exposure and reachable vulnerable dependencies, rotate any confirmed exposed credentials, and require a successful retest before closure.",styles["BodySmall"]), PageBreak()]

    # 02 Scope
    story += [Paragraph("02 · Scope, assets and assumptions",styles["Section"]),
        Paragraph(f"<b>Project identifier:</b> {escape(project)}<br/><b>Source revision:</b> {escape(revision or 'Not supplied')}<br/><b>Evidence sources:</b> {escape(', '.join(by_engine.keys()) or 'None')}",styles["BodySmall"]),
        Paragraph("Repository scanning evaluates the files available to the scanner worker at execution time. It does not automatically prove that the deployed artifact was built from the same revision. Dynamic testing evaluates only the explicitly supplied and allowlisted target URL.",styles["BodySmall"]),
        Paragraph("The assessment excludes assets, branches, environments, credentials, and dependencies that were not supplied or accessible. Coverage gaps must remain visible as gaps; they must never be interpreted as zero risk.",styles["BodySmall"]), PageBreak()]

    # 03 Coverage
    story += [Paragraph("03 · Scanner coverage and execution",styles["Section"])]
    rows=[["Scanner","Status","Findings","Duration"]]
    for r in scan_results:
        rows.append([r.get("scanner","—"),r.get("status","—"),str(len(r.get("findings",[]))),f"{r.get('duration_seconds',0):.1f}s"])
    t=Table(rows,colWidths=[43*mm,35*mm,28*mm,30*mm],repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#182b4a")),("TEXTCOLOR",(0,0),(-1,0),colors.white),
        ("GRID",(0,0),(-1,-1),.4,colors.HexColor("#ccd4df")),("PADDING",(0,0),(-1,-1),7),("FONTSIZE",(0,0),(-1,-1),8)]))
    story += [t,Spacer(1,8*mm),Paragraph("A job marked failed or unsupported is a coverage failure, not a clean result. Confirm the tool version, ruleset, target scope, and exit status before relying on a scan for a release decision.",styles["BodySmall"]),PageBreak()]

    # 04 Risk distribution
    story += [Paragraph("04 · Risk distribution and prioritization",styles["Section"])]
    sevrows=[["Severity","Count","Suggested response"]]
    sevrows += [[level,str(by_severity[level]),action] for level,action in [
        ("CRITICAL","Immediate validation; contain active exposure and assign an emergency owner."),
        ("HIGH","Prioritize remediation in the current sprint or release gate."),
        ("MEDIUM","Plan remediation based on reachability, exposure and business impact."),
        ("LOW","Address through normal engineering hygiene and backlog management."),
        ("INFO","Review context and retain only where it adds operational value.")]]
    t=Table(sevrows,colWidths=[30*mm,18*mm,90*mm],repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#182b4a")),("TEXTCOLOR",(0,0),(-1,0),colors.white),
        ("GRID",(0,0),(-1,-1),.4,colors.HexColor("#ccd4df")),("PADDING",(0,0),(-1,-1),7),("FONTSIZE",(0,0),(-1,-1),8)]))
    story += [t,Spacer(1,8*mm),Paragraph("Severity is an upstream scanner attribute. Final risk acceptance should also account for exploitability, asset criticality, internet exposure, data sensitivity, compensating controls, and remediation feasibility.",styles["BodySmall"]),PageBreak()]

    groups=[
      ("05 · Critical and high findings",[f for f in findings if f.get("severity") in ("CRITICAL","HIGH")],"Validate exploitability, affected runtime paths, public exposure and available fixes. Treat exposed credentials as compromised until rotated and verified."),
      ("06 · Medium findings",[f for f in findings if f.get("severity")=="MEDIUM"],"Prioritize by reachability, attack preconditions, privileges required, affected assets and whether a safe upstream fix is available."),
      ("07 · Low and informational findings",[f for f in findings if f.get("severity") in ("LOW","INFO")],"Use these results to improve secure defaults, maintainability and defense-in-depth. Avoid treating informational output as confirmed vulnerabilities."),
      ("08 · Static application security testing",[f for f in findings if f.get("category")=="SAST"],"Review source and data flow at the reported location. Confirm attacker-controlled input, trust boundaries, validation, encoding, authorization and sink behavior."),
      ("09 · Software composition analysis",[f for f in findings if f.get("category")=="SCA"],"Confirm direct or transitive dependency, installed version, lockfile and runtime reachability. Prefer patched versions and review breaking changes before upgrade."),
      ("10 · Dynamic application security testing",[f for f in findings if f.get("category")=="DAST"],"Validate each alert against the tested environment. Passive baseline scans do not cover all active attack classes or authenticated application workflows."),
      ("11 · Code quality and maintainability",[f for f in findings if f.get("category")=="CODE_QUALITY"],"Use complexity and lint findings to guide refactoring, tests and code ownership. Quality metrics are engineering signals, not direct vulnerability evidence."),
    ]
    for heading, items, guidance in groups:
        story.append(Paragraph(heading,styles["Section"]))
        story.append(Paragraph(guidance,styles["BodySmall"]))
        if items:
            for f in items[:80]: story.append(_finding_block(f,styles))
            if len(items)>80: story.append(Paragraph(f"{len(items)-80} additional findings are available in the machine-readable scan output.",styles["BodySmall"]))
        else:
            story.append(Paragraph("No findings were returned for this section by the completed scanners. This is not proof of absence; consult the coverage and scanner execution sections for failed or unsupported jobs.",styles["BodySmall"]))
        story.append(PageBreak())

    # 12 Remediation roadmap
    story += [Paragraph("12 · Remediation roadmap and governance",styles["Section"]),
        Paragraph("<b>Contain:</b> rotate confirmed exposed secrets, revoke tokens, and restrict vulnerable public entry points where required.<br/><b>Correct:</b> apply secure code changes, patched dependencies, hardened configuration, or server-side controls.<br/><b>Verify:</b> rerun the same scanner and confirm the original fingerprint is resolved; add regression tests for exploitable defects.<br/><b>Govern:</b> assign an accountable owner, due date, risk acceptance approver, and evidence link.",styles["BodySmall"]),
        Paragraph("Recommended release gate: block release for confirmed critical issues and policy-defined high-risk conditions. Exceptions should be time-bound, documented, approved by the risk owner, and monitored.",styles["BodySmall"]),PageBreak()]

    # 13 Limitations
    story += [Paragraph("13 · Limitations, confidence and coverage gaps",styles["Section"]),
        Paragraph("Detection quality depends on scanner versions, rulesets, language support, repository completeness, dependency metadata, build context, target availability, authentication coverage, and configuration. Static analysis can report false positives and miss runtime behavior. Dynamic testing cannot inspect every code path and may miss authenticated or asynchronous flows.",styles["BodySmall"]),
        Paragraph("A successful scan is not a certification, penetration test, compliance attestation, or guarantee that the application is secure. A failed, skipped, timed-out, or unsupported scanner must be recorded as a gap and addressed before a coverage claim is made.",styles["BodySmall"]),PageBreak()]

    # 14 Evidence appendix
    story += [Paragraph("14 · Evidence appendix and references",styles["Section"]),
        Paragraph("Normalized records retain scanner name, category, severity, rule identifier, file or URL location, line number, package metadata, and remediation references when provided by the upstream tool. Raw secret material is deliberately excluded from platform persistence and reporting.",styles["BodySmall"]),
        Paragraph("Use the scanner-native JSON/SARIF output for full rule metadata, code flows, package paths, and upstream references. Preserve the original scan artifacts alongside this PDF for audit and reproducibility.",styles["BodySmall"]),
        Paragraph("Assessment generated by Sentinel DevSecOps. Report conclusions must be reviewed by qualified application-security personnel before operational or compliance decisions.",styles["BodySmall"])]
    def footer(canvas, document):
        canvas.saveState(); canvas.setStrokeColor(colors.HexColor("#d9e0e9"))
        canvas.line(18*mm,14*mm,A4[0]-18*mm,14*mm); canvas.setFont("Helvetica",8)
        canvas.setFillColor(colors.HexColor("#6b7789"))
        canvas.drawString(18*mm,9*mm,"SENTINEL · CONFIDENTIAL SECURITY ASSESSMENT")
        canvas.drawRightString(A4[0]-18*mm,9*mm,f"Page {document.page}"); canvas.restoreState()
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    return buf.getvalue()
