"""Export normalized scanner findings as SARIF 2.1.0 for code-scanning interoperability."""
from __future__ import annotations

def build_sarif(project: str, scan_id: int, scan_results: list[dict]) -> dict:
    rules = {}
    results = []
    level_map = {"CRITICAL":"error","HIGH":"error","MEDIUM":"warning","LOW":"note","INFO":"note"}
    for scan in scan_results:
        scanner = scan.get("scanner", "unknown")
        for finding in scan.get("findings", []):
            rule_id = str(finding.get("rule_id") or finding.get("id") or "generic-finding")
            tool_name = scanner.replace("-", " ").title()
            rules.setdefault((tool_name, rule_id), {
                "id": rule_id,
                "shortDescription": {"text": str(finding.get("title") or rule_id)[:500]},
                "fullDescription": {"text": str(finding.get("description") or "")[:3000]},
                "properties": {"category": finding.get("category"), "severity": finding.get("severity")},
            })
            result = {
                "ruleId": rule_id,
                "level": level_map.get(finding.get("severity", "INFO"), "note"),
                "message": {"text": str(finding.get("title") or "Security finding")[:1000]},
                "partialFingerprints": {"sentinel/v1": str(finding.get("id") or "")},
                "properties": {
                    "scanner": scanner, "category": finding.get("category"),
                    "severity": finding.get("severity"), "cve": finding.get("cve"),
                    "package": finding.get("package"), "fixedVersion": finding.get("fixed_version"),
                },
            }
            location = finding.get("file_path") or finding.get("url")
            if location:
                physical = {"artifactLocation": {"uri": str(location)}}
                if finding.get("line"):
                    physical["region"] = {"startLine": int(finding["line"])}
                result["locations"] = [{"physicalLocation": physical}]
            results.append(result)
    runs = []
    by_tool = {}
    for (tool, _), rule in rules.items():
        by_tool.setdefault(tool, []).append(rule)
    for tool, tool_rules in by_tool.items():
        tool_results = [r for r in results if r["properties"]["scanner"].replace("-", " ").title() == tool]
        runs.append({
            "tool": {"driver": {"name": tool, "rules": tool_rules}},
            "automationDetails": {"id": f"sentinel/{scan_id}/{tool.lower().replace(' ', '-') }"},
            "results": tool_results,
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
        "properties": {"project": project, "scanId": scan_id},
    }
