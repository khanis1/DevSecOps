import re

from app.reporting import build_security_report, group_findings


def _alert(number, **extra):
    return {"id": str(number), "scanner": "owasp-zap", "category": "DAST", "severity": "MEDIUM",
            "title": "Missing Anti-clickjacking Header", "rule_id": "10020", "url": f"https://example.com/{number}", **extra}


def _pages(pdf):
    return max(int(x) for x in re.findall(rb"/Count\s+(\d+)", pdf))


def test_repeated_alerts_become_one_issue_sorted_by_severity():
    findings = [_alert(n) for n in range(300)] + [_alert(999, severity="HIGH", title="Vulnerable JS Library", rule_id="10003")]
    issues = group_findings(findings)
    assert [(i["id"], i["severity"], len(i["locations"])) for i in issues] == [("SEC-01", "HIGH", 1), ("SEC-02", "MEDIUM", 300)]
    assert issues[1]["owner"] == "Server / DevOps"


def test_report_stays_short_for_many_repeated_alerts():
    pdf = build_security_report("https://example.com", "", [
        {"scanner": "owasp-zap", "status": "completed", "duration_seconds": 61.8,
         "findings": [_alert(n) for n in range(2000)]}], "2026-12-29T17:00:00+00:00")
    assert pdf.startswith(b"%PDF")
    assert 3 <= _pages(pdf) <= 8


def test_report_handles_markup_in_values_and_failed_scans():
    hostile = _alert(1, title="<script> & more", url="https://example.com/?a=<b>&c=\"d\"", references=["https://x.test/<y>"])
    for findings in ([hostile], []):
        pdf = build_security_report("<p> & co", "a<b", [{"scanner": "zap", "status": "failed", "findings": findings}])
        assert pdf.startswith(b"%PDF")
