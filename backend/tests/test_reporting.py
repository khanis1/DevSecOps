import re
from app.reporting import build_security_report

def test_report_is_valid_multi_page_pdf_with_real_findings():
    pdf = build_security_report("payments-api", "abc123", [
        {"scanner":"semgrep","status":"completed","duration_seconds":2.4,"findings":[
            {"id":"1","scanner":"semgrep","category":"SAST","severity":"HIGH","title":"SQL injection",
             "description":"Unsafe query construction.","file_path":"src/db.py","line":42,"rule_id":"python.sql-injection"}
        ]}
    ])
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 2500
    counts = [int(x) for x in re.findall(rb"/Count\s+(\d+)", pdf)]
    assert counts and max(counts) >= 14
