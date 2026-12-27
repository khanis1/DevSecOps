"""Adapters for specialist security scanners and the OWASP ZAP daemon."""
from __future__ import annotations
import hashlib, json, os, shutil, socket, subprocess, time, ipaddress, re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
import httpx

@dataclass
class Finding:
    id: str
    scanner: str
    category: str
    severity: str
    title: str
    description: str
    file_path: str | None = None
    line: int | None = None
    rule_id: str | None = None
    cve: str | None = None
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    url: str | None = None
    references: list[str] | None = None
    raw: dict[str, Any] | None = None
    def to_dict(self):
        data = asdict(self)
        data.pop("raw", None)  # raw upstream payloads can contain source snippets or secret material
        return data

@dataclass
class ScanResult:
    scanner: str
    status: str
    duration_seconds: float
    findings: list[Finding]
    error: str | None = None
    artifacts: dict[str, Any] | None = None
    def to_dict(self):
        return {"scanner":self.scanner,"status":self.status,"duration_seconds":self.duration_seconds,
                "findings":[f.to_dict() for f in self.findings],"error":self.error,
                "artifacts":self.artifacts or {}}

def _severity(value):
    value = str(value or "INFO").upper()
    aliases = {"BLOCKER": "CRITICAL", "ERROR": "HIGH", "WARNING": "MEDIUM",
               "NOTE": "LOW", "MAJOR": "HIGH", "MINOR": "LOW"}
    value = aliases.get(value, value)
    return value if value in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} else "INFO"

def _finding(scanner, category, title, description, **kwargs):
    severity=_severity(kwargs.pop("severity","INFO"))
    stable="|".join(str(kwargs.get(k) or "") for k in ("file_path","line","rule_id","cve","package","url"))
    stable += "|"+scanner+"|"+str(title)
    return Finding(hashlib.sha256(stable.encode()).hexdigest()[:24],scanner,category,severity,
                   str(title)[:500],str(description)[:5000],**kwargs)

def _run_json(scanner, command, cwd, timeout=600):
    if not shutil.which(command[0]): raise RuntimeError(f"{scanner} is not installed in the scanner worker.")
    import tempfile
    started=time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"sentinel-{scanner}-") as temp:
        report=Path(temp)/"report.json"
        command=[arg.replace("{report}",str(report)) for arg in command]
        completed=subprocess.run(command,cwd=cwd,capture_output=True,text=True,timeout=timeout,check=False,
                                 env={**os.environ,"NO_COLOR":"1","CI":"true"})
        duration=time.monotonic()-started
        if completed.returncode not in (0, 1):
            detail = (completed.stderr or completed.stdout or "No diagnostic output")[-1800:]
            raise RuntimeError(f"{scanner} exited with code {completed.returncode}: {detail}")
        if report.exists():
            data = json.loads(report.read_text(encoding="utf-8"))
        else:
            try:
                data = json.loads(completed.stdout or "")
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    f"{scanner} did not produce valid JSON output (exit code {completed.returncode})."
                ) from exc
        return data, completed.stderr[-2000:], duration

def run_semgrep(root):
    try:
        configs = [item.strip() for item in os.getenv("SEMGREP_CONFIGS", "auto").split(",") if item.strip()]
        if not configs:
            configs = ["auto"]
        command = ["semgrep", "scan"]
        for config in configs:
            command.extend(["--config", config])
        builtin_rules = Path(__file__).resolve().parent.parent / "rules" / "semgrep" / "sentinel-python.yml"
        if builtin_rules.is_file():
            command.extend(["--config", str(builtin_rules)])
        command.extend(["--metrics=off", "--json", "--output", "{report}", "."])
        data,stderr,duration=_run_json("Semgrep",command,root)
        findings=[]
        for item in data.get("results",[]):
            extra=item.get("extra",{}); meta=extra.get("metadata",{})
            findings.append(_finding("semgrep","SAST",extra.get("message") or item.get("check_id","Semgrep finding"),
                extra.get("lines") or extra.get("message",""),severity=meta.get("severity",extra.get("severity","MEDIUM")),
                file_path=item.get("path"),line=(item.get("start") or {}).get("line"),rule_id=item.get("check_id"),
                references=meta.get("references",[]),raw=item))
        return ScanResult("semgrep","completed",duration,findings,stderr or None)
    except Exception as e: return ScanResult("semgrep","failed",0,[],str(e))

def run_gitleaks(root):
    try:
        command = ["gitleaks", "git", "--report-format", "json", "--report-path", "{report}", "--no-banner", "--redact", "."] if (root / ".git").exists() else ["gitleaks", "dir", "--report-format", "json", "--report-path", "{report}", "--no-banner", "--redact", "."]
        data,stderr,duration=_run_json("Gitleaks",command,root)
        findings=[]
        for item in data if isinstance(data,list) else []:
            findings.append(_finding("gitleaks","SECRETS",item.get("Description") or item.get("RuleID","Secret detected"),
                "Potential secret detected. Secret values are never stored in the platform.",
                severity="CRITICAL",file_path=item.get("File"),line=item.get("StartLine"),rule_id=item.get("RuleID"),
                raw={k:v for k,v in item.items() if k.lower() not in {"secret","match"}}))
        return ScanResult("gitleaks","completed",duration,findings,stderr or None)
    except Exception as e: return ScanResult("gitleaks","failed",0,[],str(e))

def run_trivy(root):
    try:
        data,stderr,duration=_run_json("Trivy",["trivy","fs","--format","json","--output","{report}","--scanners","vuln,misconfig,secret,license","--skip-dirs",".git,.venv,node_modules","."],root,900)
        findings=[]
        for result in data.get("Results",[]):
            target=result.get("Target")
            for v in result.get("Vulnerabilities") or []:
                findings.append(_finding("trivy","SCA",v.get("Title") or v.get("VulnerabilityID","Dependency vulnerability"),
                    v.get("Description") or "Known vulnerability in dependency.",severity=v.get("Severity"),
                    file_path=target,rule_id=v.get("VulnerabilityID"),cve=v.get("VulnerabilityID"),
                    package=v.get("PkgName"),installed_version=v.get("InstalledVersion"),fixed_version=v.get("FixedVersion"),
                    references=v.get("References",[]),raw=v))
            for m in result.get("Misconfigurations") or []:
                findings.append(_finding("trivy","IAC",m.get("Title","Infrastructure misconfiguration"),m.get("Message",""),
                    severity=m.get("Severity"),file_path=target,line=(m.get("CauseMetadata") or {}).get("StartLine"),
                    rule_id=m.get("ID"),references=m.get("References",[]),raw=m))
            for s in result.get("Secrets") or []:
                findings.append(_finding("trivy","SECRETS",s.get("Title","Secret detected"),
                    "Potential secret detected. Secret contents are omitted.",severity=s.get("Severity"),
                    file_path=target,line=s.get("StartLine"),rule_id=s.get("RuleID"),
                    raw={k:v for k,v in s.items() if k.lower() not in {"match","secret"}}))
            for license_item in result.get("Licenses") or []:
                findings.append(_finding("trivy","LICENSE",
                    license_item.get("Name","License policy finding"),
                    license_item.get("Severity") or "License detected.",
                    severity=license_item.get("Severity","LOW"),
                    file_path=target,package=license_item.get("PkgName"),
                    rule_id=license_item.get("Category") or license_item.get("Name")))
        sbom = None
        sbom_error = None
        sbom_duration = 0.0
        try:
            sbom, sbom_stderr, sbom_duration = _run_json(
                "Trivy SBOM",
                ["trivy","fs","--format","cyclonedx","--output","{report}",
                 "--skip-dirs",".git,.venv,node_modules","."],
                root, 900,
            )
            if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
                raise RuntimeError("Trivy did not return a valid CycloneDX SBOM.")
        except Exception as exc:
            sbom_error = f"SBOM generation failed: {exc}"
        status = "completed" if sbom is not None else "partial"
        return ScanResult("trivy",status,duration+sbom_duration,findings,
                          sbom_error or stderr or None,
                          {"sbom_cyclonedx": sbom} if sbom is not None else {})
    except Exception as e: return ScanResult("trivy","failed",0,[],str(e))

def run_ruff(root):
    try:
        data,stderr,duration=_run_json("Ruff",["ruff","check","--output-format","json","--output-file","{report}","."],root)
        findings=[_finding("ruff","CODE_QUALITY",x.get("message","Lint finding"),x.get("code",""),severity="LOW",
            file_path=x.get("filename"),line=(x.get("location") or {}).get("row"),rule_id=x.get("code"),raw=x)
            for x in (data if isinstance(data,list) else [])]
        return ScanResult("ruff","completed",duration,findings,stderr or None)
    except Exception as e: return ScanResult("ruff","failed",0,[],str(e))

def run_radon(root):
    """Measure Python cyclomatic complexity and maintainability; quality metrics are not security findings."""
    try:
        cc, stderr1, duration1 = _run_json("Radon CC", ["radon", "cc", "-j", "-s", "."], root)
        mi, stderr2, duration2 = _run_json("Radon MI", ["radon", "mi", "-j", "."], root)
        findings = []
        for file_path, blocks in (cc or {}).items():
            for block in blocks:
                complexity = int(block.get("complexity", 0))
                if complexity >= 10:
                    findings.append(_finding("radon", "CODE_QUALITY",
                        f"High cyclomatic complexity: {block.get('name', 'code block')}",
                        f"Measured cyclomatic complexity is {complexity}. Consider decomposing the logic and adding focused tests.",
                        severity="MEDIUM" if complexity >= 20 else "LOW", file_path=file_path,
                        line=block.get("lineno"), rule_id="radon.cc"))
        for file_path, metric in (mi or {}).items():
            score = float(metric.get("mi", 100))
            if score < 50:
                findings.append(_finding("radon", "CODE_QUALITY", "Low maintainability index",
                    f"Maintainability index is {score:.1f}/100 (rank {metric.get('rank', 'unknown')}).",
                    severity="LOW", file_path=file_path, rule_id="radon.mi"))
        return ScanResult("radon", "completed", duration1 + duration2, findings, (stderr1 + stderr2) or None)
    except Exception as e:
        return ScanResult("radon", "failed", 0, [], str(e))

def validate_dast_target(target):
    parsed=urlparse(target)
    if parsed.scheme not in {"http","https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("DAST target must be a valid HTTP(S) URL without credentials.")
    from . import settings as integration_settings
    allowed = integration_settings.allowed_dast_hosts()
    host=parsed.hostname.lower()
    if host not in allowed: raise ValueError("Target host is not in DAST_ALLOWED_HOSTS; written authorization and explicit allowlisting are required.")
    try: addresses={ipaddress.ip_address(host)}
    except ValueError:
        try: addresses={ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(host,parsed.port or (443 if parsed.scheme=="https" else 80))}
        except OSError as e: raise ValueError("Target DNS resolution failed.") from e
    if not addresses:
        raise ValueError("DAST target did not resolve to an address.")
    if any(
        a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast or a.is_reserved
        for a in addresses
    ):
        raise ValueError("Loopback, link-local, unspecified, multicast and reserved DAST addresses are blocked.")
    if any(not a.is_global for a in addresses) and not integration_settings.dast_private_targets_enabled():
        raise ValueError("Private-network targets are blocked. Enable the explicit private-network DAST option only for an authorized internal asset.")
    if any(a.version == 6 and a.ipv4_mapped and not a.ipv4_mapped.is_global for a in addresses):
        raise ValueError("IPv4-mapped private DAST addresses are blocked.")
    return target

def _dast_scope_regex(target: str) -> str:
    parsed = urlparse(target)
    host_pattern = re.escape(parsed.hostname or "")
    default_port = 443 if parsed.scheme == "https" else 80
    if parsed.port and parsed.port != default_port:
        port_pattern = f":{parsed.port}"
    else:
        port_pattern = f"(?::{default_port})?"
    return f"^{re.escape(parsed.scheme)}://{host_pattern}{port_pattern}(?:/.*)?$"


def run_zap_baseline(target, active=False):
    started = time.monotonic()
    base = os.getenv("ZAP_API_URL", "http://zap:8080").rstrip("/")
    key = os.getenv("ZAP_API_KEY", "")
    context_name = None
    try:
        target = validate_dast_target(target)
        scope_regex = _dast_scope_regex(target)
        context_name = "sentinel-" + __import__("uuid").uuid4().hex[:12]

        with httpx.Client(timeout=20) as client:
            ready_deadline = time.monotonic() + 90
            while time.monotonic() < ready_deadline:
                try:
                    health = client.get(base + "/JSON/core/view/version/", params={"apikey": key})
                    health.raise_for_status()
                    break
                except httpx.HTTPError:
                    time.sleep(3)
            else:
                raise RuntimeError("OWASP ZAP daemon did not become ready within 90 seconds.")

            created = client.get(
                base + "/JSON/context/action/newContext/",
                params={"apikey": key, "contextName": context_name},
            )
            created.raise_for_status()
            if not created.json().get("contextId"):
                raise RuntimeError("ZAP did not create a scan context.")
            included = client.get(
                base + "/JSON/context/action/includeInContext/",
                params={"apikey": key, "contextName": context_name, "regex": scope_regex},
            )
            included.raise_for_status()

            spider = client.get(
                base + "/JSON/spider/action/scan/",
                params={
                    "apikey": key, "url": target, "maxChildren": "10",
                    "contextName": context_name, "subtreeOnly": "true",
                },
            )
            spider.raise_for_status()
            scan_id = spider.json().get("scan")
            if scan_id is None:
                raise RuntimeError("ZAP did not start the in-scope spider scan.")

            deadline = time.monotonic() + 300
            while time.monotonic() < deadline:
                state = client.get(
                    base + "/JSON/spider/view/status/",
                    params={"apikey": key, "scanId": scan_id},
                )
                state.raise_for_status()
                if int(state.json().get("status", 0)) >= 100:
                    break
                time.sleep(2)
            else:
                raise RuntimeError("ZAP spider scan timed out.")

            passive_deadline = time.monotonic() + 180
            while time.monotonic() < passive_deadline:
                state = client.get(
                    base + "/JSON/pscan/view/recordsToScan/", params={"apikey": key}
                )
                state.raise_for_status()
                if int(state.json().get("recordsToScan", 0)) == 0:
                    break
                time.sleep(2)

            if active:
                if os.getenv("DAST_ACTIVE_ENABLED", "false").lower() != "true":
                    raise RuntimeError(
                        "Active DAST is disabled. Set DAST_ACTIVE_ENABLED=true only after approving the target and test window."
                    )
                active_response = client.get(
                    base + "/JSON/ascan/action/scan/",
                    params={
                        "apikey": key, "url": target, "recurse": "true",
                        "inScopeOnly": "true", "contextId": created.json()["contextId"],
                    },
                )
                active_response.raise_for_status()
                active_id = active_response.json().get("scan")
                if active_id is None:
                    raise RuntimeError("ZAP did not start the active scan.")
                active_deadline = time.monotonic() + 900
                while time.monotonic() < active_deadline:
                    state = client.get(
                        base + "/JSON/ascan/view/status/",
                        params={"apikey": key, "scanId": active_id},
                    )
                    state.raise_for_status()
                    if int(state.json().get("status", 0)) >= 100:
                        break
                    time.sleep(3)
                else:
                    raise RuntimeError("ZAP active scan timed out.")

            alerts = client.get(
                base + "/JSON/alert/view/alerts/",
                params={"apikey": key, "baseurl": target, "start": "0", "count": "5000"},
            )
            alerts.raise_for_status()
            client.get(
                base + "/JSON/context/action/removeContext/",
                params={"apikey": key, "contextName": context_name},
            ).raise_for_status()

        findings = []
        for item in alerts.json().get("alerts", []):
            risk = str(item.get("risk", "Informational")).lower()
            severity = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "informational": "INFO"}.get(risk, "INFO")
            findings.append(_finding(
                "owasp-zap", "DAST", item.get("alert", "Web security alert"),
                item.get("description", ""), severity=severity, url=item.get("url"),
                rule_id=item.get("pluginId"), references=[item.get("reference", "")],
                raw={"solution": item.get("solution"), "confidence": item.get("confidence")},
            ))
        return ScanResult(
            "owasp-zap-active" if active else "owasp-zap",
            "completed", time.monotonic() - started, findings,
        )
    except Exception as exc:
        if context_name:
            try:
                httpx.get(
                    base + "/JSON/context/action/removeContext/",
                    params={"apikey": key, "contextName": context_name},
                    timeout=5,
                )
            except httpx.HTTPError:
                pass
        return ScanResult(
            "owasp-zap-active" if active else "owasp-zap",
            "failed", time.monotonic() - started, [], str(exc),
        )

def run_repository_scans(root, selected):
    runners={"semgrep":run_semgrep,"gitleaks":run_gitleaks,"trivy":run_trivy,"ruff":run_ruff,"radon":run_radon}
    return [runners[name](root) if name in runners else ScanResult(name,"unsupported",0,[],"Unknown scanner.")
            for name in selected]
