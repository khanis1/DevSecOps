"""Cross-scanner correlation and contextual risk prioritization.

This module is deliberately deterministic and explainable. It emits candidate
correlations and attack paths, not claims of confirmed exploitability.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any

_SEVERITY = {"CRITICAL": 95, "HIGH": 78, "MEDIUM": 52, "LOW": 25, "INFO": 8, "UNKNOWN": 15}
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def _walk_strings(value: Any):
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in {"cve", "cve_id", "vulnerability_id", "vuln_id"} and isinstance(item, str):
                yield item
            yield from _walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)
    elif isinstance(value, str):
        yield value


def _cves(finding: dict) -> list[str]:
    values = [finding.get("title") or "", finding.get("description") or ""]
    values.extend(_walk_strings(finding.get("raw_evidence") or {}))
    found = set()
    for value in values:
        found.update(match.upper() for match in _CVE.findall(value))
    return sorted(found)


def _correlation_key(finding: dict) -> str | None:
    cves = _cves(finding)
    if cves:
        return "cve:" + cves[0]
    package = (finding.get("package") or "").strip().lower()
    cwe = (finding.get("cwe") or "").strip().upper()
    if package and cwe:
        return f"package-cwe:{package}:{cwe}"
    path = (finding.get("file_path") or "").strip().lower()
    rule = (finding.get("rule_id") or "").strip().lower()
    if path and (rule or cwe):
        return f"code:{path}:{rule or cwe}"
    return None


def _score(finding: dict, asset: dict) -> tuple[int, list[str]]:
    severity = str(finding.get("severity") or "UNKNOWN").upper()
    score = _SEVERITY.get(severity, 15)
    factors = [f"severity:{severity.lower()}"]
    tags = asset.get("tags") or {}
    public = bool(tags.get("internet_facing") or tags.get("publicly_accessible") or tags.get("public"))
    if public:
        score += 12
        factors.append("internet-facing asset")
    if tags.get("critical_service"):
        score += 10
        factors.append("business-critical service")
    if tags.get("contains_sensitive_data"):
        score += 10
        factors.append("sensitive-data asset")
    environment = str(asset.get("environment") or "").lower()
    if environment in {"production", "prod"}:
        score += 8
        factors.append("production environment")
    evidence = finding.get("raw_evidence") or {}
    if evidence.get("known_exploited") is True or evidence.get("kev") is True:
        score += 15
        factors.append("known-exploited-vulnerability evidence")
    if evidence.get("exploit_available") is True:
        score += 8
        factors.append("exploit-available evidence")
    return min(100, score), factors


def build_finding_intelligence(assets: list[dict], findings: list[dict]) -> dict:
    asset_by_id = {int(asset["id"]): asset for asset in assets}
    enriched = []
    groups: dict[tuple[int, str], list[dict]] = defaultdict(list)
    for item in findings:
        asset = asset_by_id.get(int(item.get("asset_id", -1)))
        if asset is None:
            continue
        score, factors = _score(item, asset)
        record = {**item, "risk_score": score, "risk_factors": factors,
                  "asset": {"id": asset["id"], "type": asset["type"],
                            "identifier": asset["identifier"], "environment": asset.get("environment")}}
        enriched.append(record)
        key = _correlation_key(item)
        if key and item.get("status") in {"open", "in_progress"}:
            groups[(int(item["asset_id"]), key)].append(record)

    correlated = []
    for (asset_id, key), members in groups.items():
        scanners = sorted({str(member.get("scanner") or "unknown") for member in members})
        if len(members) < 2 or len(scanners) < 2:
            continue
        digest = hashlib.sha256(f"{asset_id}:{key}".encode()).hexdigest()
        correlated.append({
            "correlation_id": digest[:20], "asset_id": asset_id,
            "correlation_key": key, "finding_ids": [member["id"] for member in members],
            "scanners": scanners, "scanner_count": len(scanners),
            "finding_count": len(members), "max_risk_score": max(m["risk_score"] for m in members),
            "title": members[0]["title"],
        })
    correlated.sort(key=lambda item: (-item["max_risk_score"], -item["scanner_count"], item["correlation_id"]))

    paths = []
    for asset in assets:
        related = [item for item in enriched if item["asset"]["id"] == asset["id"]]
        tags = asset.get("tags") or {}
        exposed = bool(tags.get("internet_facing") or tags.get("publicly_accessible") or tags.get("public"))
        critical = [item for item in related if item["severity"] in {"CRITICAL", "HIGH"}
                    and item["status"] in {"open", "in_progress"}]
        if exposed and critical:
            paths.append({
                "path_id": hashlib.sha256(f"exposure:{asset['id']}".encode()).hexdigest()[:20],
                "confidence": "candidate",
                "type": "internet_exposure_to_high_impact_finding",
                "asset_id": asset["id"], "asset": asset["identifier"],
                "entry_condition": "Asset is tagged as internet-facing/publicly accessible.",
                "impact_nodes": [{"finding_id": item["id"], "title": item["title"],
                                  "severity": item["severity"], "risk_score": item["risk_score"]}
                                 for item in sorted(critical, key=lambda x: -x["risk_score"])],
                "risk_score": max(item["risk_score"] for item in critical),
                "disclaimer": "Potential attack path for analyst validation; not proof of reachability or exploitability.",
            })
    paths.sort(key=lambda item: -item["risk_score"])
    enriched.sort(key=lambda item: (-item["risk_score"], item["id"]))
    return {"summary": {"findings_analyzed": len(enriched), "correlation_groups": len(correlated),
                        "candidate_attack_paths": len(paths),
                        "critical_or_high": sum(item["severity"] in {"CRITICAL", "HIGH"}
                                                and item["status"] in {"open", "in_progress"}
                                                for item in enriched)},
            "findings": enriched, "correlations": correlated, "attack_paths": paths,
            "assets": assets}
