"""DevSecOps API service: scanner orchestration, scan history, DAST and PR review ingestion."""
from __future__ import annotations
import os
import re
import base64
import subprocess
import tempfile
import httpx
from urllib.parse import urlparse
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field
from datetime import date, datetime
from typing import Literal
from .scanners import run_repository_scans, run_zap_baseline, validate_dast_target
from .storage import (initialize, save_scan, list_scans, get_scan, create_job, update_job, get_job, list_jobs, list_findings, update_finding_state, create_asset, list_assets, create_normalized_finding, list_normalized_findings, persist_finding_correlations, update_finding_correlation, update_asset_metadata)
from .reporting import build_security_report
from .github_reviews import fetch_pull_request_reviews
from .sarif import build_sarif
from . import settings as integration_settings
from .security import enforce_api_access
from .jobs import submit_job
from .celery_app import celery_app
from .correlation import build_finding_intelligence
import json
import hashlib

app = FastAPI(title="Sentinel DevSecOps API", version="2.1.0",
              description="Unified SAST, SCA, secrets, DAST, quality and pull-request review orchestration.")
app.middleware("http")(enforce_api_access)
origins = [x.strip() for x in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",") if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True,
                   allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH"], allow_headers=["*"])

class RepoScanRequest(BaseModel):
    repository_path: str | None = Field(default=None, max_length=500)
    repository_url: str | None = Field(default=None, max_length=2048)
    branch: str | None = Field(default=None, max_length=200)
    scanners: list[str] = Field(default_factory=lambda: ["semgrep", "gitleaks", "trivy", "ruff", "radon"])

class AssetCreateRequest(BaseModel):
    type: Literal["repo", "host", "container", "cloud_resource"]
    identifier: str = Field(min_length=1, max_length=2048)
    owner_team: str | None = Field(default=None, max_length=200)
    environment: str | None = Field(default=None, max_length=100)
    tags: dict = Field(default_factory=dict)


class NormalizedFindingCreateRequest(BaseModel):
    asset_id: int = Field(gt=0)
    scanner: str = Field(min_length=1, max_length=64)
    rule_id: str | None = Field(default=None, max_length=512)
    title: str = Field(min_length=1, max_length=1000)
    description: str | None = None
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
    cvss_vector: str | None = Field(default=None, max_length=512)
    cwe: str | None = Field(default=None, max_length=64)
    file_path: str | None = Field(default=None, max_length=2048)
    line: int | None = Field(default=None, ge=1)
    package: str | None = Field(default=None, max_length=512)
    version: str | None = Field(default=None, max_length=256)
    fixed_version: str | None = Field(default=None, max_length=256)
    status: Literal["open", "triaged", "suppressed", "fixed", "false_positive"] = "open"
    owner: str | None = Field(default=None, max_length=200)
    sla_due: datetime | None = None
    raw_evidence: dict = Field(default_factory=dict)
    fingerprint: str = Field(pattern="^[a-fA-F0-9]{64}$")


def _validate_git_url(value: str) -> str:
    value = value.strip()
    allowed = integration_settings.allowed_git_hosts()
    scp = re.fullmatch(r"git@([A-Za-z0-9.-]+):([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)", value)
    if scp:
        raise HTTPException(status_code=400, detail="SSH clone URLs are disabled; use HTTPS with a scoped access token.")
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.hostname.lower() not in allowed:
        raise HTTPException(status_code=400, detail="Use an HTTPS URL from an allowlisted Git host.")
    if parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.query or parsed.fragment:
        raise HTTPException(status_code=400, detail="Embedded credentials, custom ports, query strings and fragments are not allowed.")
    if not re.fullmatch(r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+(?:\.git)?/?", parsed.path):
        raise HTTPException(status_code=400, detail="Repository URL must identify owner and repository.")
    return value

def _clone_repository(repository_url: str, branch_name: str | None, destination: Path):
    safe_url = _validate_git_url(repository_url)
    if branch_name and (branch_name.startswith("-") or ".." in branch_name or "\\" in branch_name or "\x00" in branch_name):
        raise HTTPException(status_code=400, detail="Invalid Git branch name.")
    command = ["git", "-c", "protocol.file.allow=never", "clone", "--no-recurse-submodules"]
    if branch_name:
        command += ["--branch", branch_name]
    command += [safe_url, str(destination)]
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "https"}
    parsed_url = urlparse(safe_url.replace("git@", "https://", 1).replace(":", "/", 1) if safe_url.startswith("git@") else safe_url)
    host = parsed_url.hostname or (re.match(r"git@([^:]+):", safe_url).group(1) if safe_url.startswith("git@") else "")
    gitlab_url, gitlab_token = integration_settings.gitlab_credentials_for_host(host)
    github_token = os.getenv("GITHUB_TOKEN") if host == "github.com" else None
    if gitlab_token:
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"http.{gitlab_url}/.extraheader",
                    "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic " + base64.b64encode(("oauth2:" + gitlab_token).encode()).decode()})
    elif github_token:
        auth = base64.b64encode(f"x-access-token:{github_token}".encode()).decode()
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
                    "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {auth}"})
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False, env=env)
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=408, detail="Repository clone timed out.") from exc
    if result.returncode:
        raise HTTPException(status_code=400, detail="Git clone failed. Check repository access and branch name.")
    return destination

class DastScanRequest(BaseModel):
    target_url: str = Field(..., min_length=8, max_length=2048)
    mode: str = Field(default="baseline", pattern="^(baseline|active)$")
    confirm_authorized: bool = False
    ajax_spider: bool = False


class FindingStateRequest(BaseModel):
    project: str = Field(..., min_length=1, max_length=2048)
    status: str = Field(..., pattern="^(Open|In Progress|Resolved|False Positive|Risk Accepted)$")
    assignee: str | None = Field(default=None, max_length=200)
    note: str | None = Field(default=None, max_length=4000)
    risk_acceptance_until: date | None = None


class CorrelationStateRequest(BaseModel):
    status: Literal["open", "confirmed", "false_positive", "accepted_risk"]
    assignee: str | None = Field(default=None, max_length=200)
    note: str | None = Field(default=None, max_length=4000)


class AssetMetadataRequest(BaseModel):
    environment: Literal["development", "test", "staging", "production"] | None = None
    owner_team: str | None = Field(default=None, max_length=200)
    tags: dict[str, bool] | None = None

@app.on_event("startup")
def startup():
    initialize()
    # Do not mark every running job failed on API startup: another API replica
    # or a Celery worker may still be processing it. Celery late acknowledgements
    # and worker-lost redelivery own recovery of in-flight tasks.

@app.get("/health")
def health():
    return {"status": "ok", "service": "sentinel-api"}

@app.get("/api/v1/settings")
def read_settings():
    try:
        return integration_settings.get_settings()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

class IntegrationSettingsRequest(BaseModel):
    gitlab_url: str | None = Field(default=None, max_length=500)
    gitlab_token: str | None = Field(default=None, max_length=4096)
    clear_gitlab_token: bool = False
    git_allowed_hosts: list[str] | None = None
    dast_target_url: str | None = Field(default=None, max_length=2048)
    dast_allowed_hosts: list[str] | None = None
    dast_allow_private_targets: bool | None = None

class GitLabCredentialCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    url: str = Field(min_length=8, max_length=1000)
    token: str = Field(min_length=1, max_length=4096)
    token_type: str = "personal"
    resource_id: str = ""
    remote_token_id: str = ""
    enabled: bool = True


class GitLabCredentialUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    url: str | None = Field(default=None, min_length=8, max_length=1000)
    token: str | None = Field(default=None, max_length=4096)
    token_type: str | None = None
    resource_id: str | None = None
    remote_token_id: str | None = None
    enabled: bool | None = None

@app.put("/api/v1/settings")
def write_settings(request: IntegrationSettingsRequest):
    try:
        return integration_settings.update_settings(request.model_dump(exclude_unset=True))
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

@app.post("/api/v1/settings/test-gitlab")
def verify_gitlab():
    try:
        return integration_settings.test_gitlab_connection()
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc



@app.get("/api/v1/gitlab/credentials")
def list_gitlab_credentials():
    try:
        return integration_settings.list_gitlab_credentials()
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/gitlab/credentials")
def create_gitlab_credential(request: GitLabCredentialCreateRequest):
    try:
        return integration_settings.add_gitlab_credential(request.model_dump())
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.put("/api/v1/gitlab/credentials/{credential_id}")
def edit_gitlab_credential(credential_id: str, request: GitLabCredentialUpdateRequest):
    try:
        return {"credential": integration_settings.update_gitlab_credential(
            credential_id, request.model_dump(exclude_unset=True)
        )}
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/gitlab/credentials/{credential_id}/select")
def select_gitlab_credential(credential_id: str):
    try:
        return integration_settings.select_gitlab_credential(credential_id)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/gitlab/credentials/{credential_id}/test")
def test_gitlab_credential(credential_id: str):
    try:
        return integration_settings.test_gitlab_credential(credential_id)
    except (RuntimeError, ValueError, httpx.HTTPError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.delete("/api/v1/gitlab/credentials/{credential_id}")
def delete_gitlab_credential(credential_id: str):
    try:
        return integration_settings.delete_gitlab_credential(credential_id)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/gitlab/credentials/{credential_id}/revoke")
def revoke_gitlab_credential(credential_id: str):
    try:
        return integration_settings.revoke_gitlab_credential(credential_id)
    except (RuntimeError, ValueError, httpx.HTTPError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/v1/gitlab/projects")
def gitlab_projects(page: int = 1, per_page: int = 50, search: str | None = None, credential_id: str | None = None):
    if page < 1 or per_page < 1 or per_page > 100:
        raise HTTPException(status_code=400, detail="Invalid pagination values.")
    params = {"membership": "true", "simple": "true", "per_page": per_page, "page": page,
              "order_by": "last_activity_at", "sort": "desc"}
    if search:
        params["search"] = search[:100]
    try:
        response = integration_settings.gitlab_api_request("GET", "/api/v4/projects", params, credential_id)
        projects = [{
            "id": item.get("id"), "name": item.get("name"),
            "path_with_namespace": item.get("path_with_namespace"),
            "web_url": item.get("web_url"), "visibility": item.get("visibility"),
            "last_activity_at": item.get("last_activity_at"),
            "access_level": (item.get("permissions") or {}).get("project_access", {}).get("access_level")
                or (item.get("permissions") or {}).get("group_access", {}).get("access_level"),
        } for item in response.json()]
        return {"items": projects, "page": page, "per_page": per_page,
                "next_page": response.headers.get("X-Next-Page") or None,
                "total": response.headers.get("X-Total")}
    except (RuntimeError, ValueError, httpx.HTTPError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/v1/gitlab/projects/{project_id}/access-tokens")
def gitlab_project_tokens(project_id: int, credential_id: str | None = None):
    if project_id < 1:
        raise HTTPException(status_code=400, detail="Invalid GitLab project ID.")
    try:
        tokens = []
        page = 1
        next_page = None
        while page <= 10:
            response = integration_settings.gitlab_api_request(
                "GET", f"/api/v4/projects/{project_id}/access_tokens",
                {"per_page": 100, "page": page}, credential_id,
            )
            tokens.extend([{
                "id": item.get("id"), "name": item.get("name"),
                "scopes": item.get("scopes", []), "user_id": item.get("user_id"),
                "created_at": item.get("created_at"), "expires_at": item.get("expires_at"),
                "active": item.get("active"), "revoked": item.get("revoked"),
                "access_level": item.get("access_level"),
            } for item in response.json()])
            next_page = response.headers.get("X-Next-Page") or None
            if not next_page:
                break
            page = int(next_page)
        return {"items": tokens, "truncated": bool(next_page), "next_page": next_page}
    except (RuntimeError, ValueError, httpx.HTTPError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.delete("/api/v1/gitlab/projects/{project_id}/access-tokens/{token_id}")
def revoke_gitlab_project_token(project_id: int, token_id: int, credential_id: str | None = None):
    if project_id < 1 or token_id < 1:
        raise HTTPException(status_code=400, detail="Invalid GitLab project or token ID.")
    try:
        integration_settings.gitlab_api_request(
            "DELETE", f"/api/v4/projects/{project_id}/access_tokens/{token_id}", credential_id=credential_id
        )
        return {"revoked": True, "project_id": project_id, "token_id": token_id}
    except (RuntimeError, ValueError, httpx.HTTPError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

@app.get("/api/v1/scanners")
def scanners():
    return {
        "sast": [{"id": "semgrep", "name": "Semgrep"}, {"id": "bandit", "name": "Bandit (Python)"}],
        "sca_iac": [{"id": "trivy", "name": "Trivy"}],
        "secrets": [{"id": "gitleaks", "name": "Gitleaks"}],
        "dast": [{"id": "owasp-zap", "name": "OWASP ZAP", "mode": "passive baseline", "ajax_spider": "opt-in", "active_mode": "opt-in"}],
        "quality": [{"id": "ruff", "name": "Ruff"}, {"id": "radon", "name": "Radon complexity and maintainability"}],
    }

@app.post("/api/v1/assets", status_code=201)
def register_asset(request: AssetCreateRequest):
    return create_asset(request.type, request.identifier, request.owner_team, request.environment, request.tags)


@app.get("/api/v1/assets")
def assets(limit: int = 500):
    return {"items": list_assets(limit)}


@app.post("/api/v1/normalized-findings", status_code=201)
def ingest_normalized_finding(request: NormalizedFindingCreateRequest):
    try:
        return create_normalized_finding(request.model_dump(exclude_none=True))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/v1/normalized-findings")
def normalized_findings(limit: int = 1000):
    return {"items": list_normalized_findings(limit)}


@app.get("/api/v1/scans")
def scans():
    return {"items": list_scans()}


@app.get("/api/v1/findings")
def findings(limit: int = 1000):
    return {"items": list_findings(limit)}


@app.patch("/api/v1/findings/{finding_id}")
def triage_finding(finding_id: str, request: FindingStateRequest):
    existing = next(
        (item for item in list_findings(5000)
         if item.get("id") == finding_id and item.get("project") == request.project),
        None,
    )
    if existing is None:
        raise HTTPException(status_code=404, detail="Finding was not found for this project.")
    expiry = request.risk_acceptance_until
    if request.status == "Risk Accepted":
        if expiry is None or expiry < date.today():
            raise HTTPException(status_code=400, detail="Risk acceptance requires a current or future expiry date.")
        if not (request.assignee or "").strip() or not (request.note or "").strip():
            raise HTTPException(status_code=400, detail="Risk acceptance requires a named risk owner and documented justification.")
    elif expiry is not None:
        raise HTTPException(status_code=400, detail="An expiry date is only valid for Risk Accepted findings.")
    return update_finding_state(
        request.project, finding_id, request.status, request.assignee,
        request.note, expiry.isoformat() if expiry else None,
    )

@app.patch("/api/v1/assets/{asset_id}")
def patch_asset_metadata(asset_id: int, request: AssetMetadataRequest):
    payload = request.model_dump(exclude_unset=True)
    allowed_tags = {"internet_facing", "publicly_accessible", "public", "critical_service", "contains_sensitive_data"}
    if "tags" in payload and not set(payload["tags"]).issubset(allowed_tags):
        raise HTTPException(status_code=400, detail="Unsupported asset tag.")
    result = update_asset_metadata(asset_id, payload)
    if result is None:
        raise HTTPException(status_code=404, detail="Asset was not found in this tenant.")
    return result


@app.get("/api/v1/analytics/finding-intelligence")
def finding_intelligence(limit: int = 5000):
    """Return tenant-scoped cross-scanner correlation, risk scores and attack paths."""
    if limit < 1 or limit > 5000:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 5000.")
    normalized = list_normalized_findings(limit)
    result = build_finding_intelligence(list_assets(2000), normalized)
    states = persist_finding_correlations(
        result["correlations"], mark_missing_inactive=len(normalized) < limit
    )
    for group in result["correlations"]:
        group.update(states.get(group["correlation_id"], {}))
    return result


@app.patch("/api/v1/analytics/correlations/{correlation_id}")
def triage_finding_correlation(correlation_id: str, request: CorrelationStateRequest):
    if not re.fullmatch(r"[a-f0-9]{20}", correlation_id):
        raise HTTPException(status_code=400, detail="Invalid correlation identifier.")
    if request.status in {"false_positive", "accepted_risk"} and not (request.note or "").strip():
        raise HTTPException(status_code=400, detail="A documented analyst note is required for this decision.")
    if request.status == "accepted_risk" and not (request.assignee or "").strip():
        raise HTTPException(status_code=400, detail="Accepted risk requires a named owner.")
    result = update_finding_correlation(
        correlation_id, request.status, request.assignee, request.note
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Correlation group was not found in this tenant.")
    return result


@app.get("/api/v1/scans/{scan_id}")
def scan_detail(scan_id: int):
    item = get_scan(scan_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return item

def _ingest_normalized_findings(project: str, results: list[dict], asset_type: str = "repo") -> int:
    """Persist scanner output into the tenant-scoped asset/finding inventory."""
    asset = create_asset(asset_type, project)
    accepted = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}
    ingested = 0
    for scanner_result in results:
        scanner_name = str(scanner_result.get("scanner") or "unknown")[:64]
        for finding in scanner_result.get("findings") or []:
            scanner = str(finding.get("scanner") or scanner_name)[:64]
            identity = {
                key: finding.get(key)
                for key in ("rule_id", "cve", "package", "file_path", "line", "url")
                if finding.get(key) is not None
            }
            if not identity:
                identity = {"scanner_finding_id": finding.get("id") or finding.get("title")}
            fingerprint = hashlib.sha256(
                f"{asset_type}:{project}:{scanner}:".encode()
                + json.dumps(identity, sort_keys=True, default=str).encode()
            ).hexdigest()
            severity = str(finding.get("severity") or "UNKNOWN").upper()
            if severity not in accepted:
                severity = "INFO"
            line = finding.get("line")
            if not isinstance(line, int) or line < 1:
                line = None
            evidence = {
                key: finding.get(key)
                for key in ("id", "cve", "url", "references", "category", "remediation",
                            "known_exploited", "kev", "exploit_available", "cvss_score")
                if finding.get(key) is not None
            }
            create_normalized_finding({
                "asset_id": asset["id"],
                "scanner": scanner,
                "rule_id": finding.get("rule_id"),
                "title": str(finding.get("title") or "Untitled finding")[:1000],
                "description": finding.get("description"),
                "severity": severity,
                "file_path": finding.get("file_path"),
                "line": line,
                "cwe": finding.get("cwe"),
                "package": finding.get("package"),
                "version": finding.get("installed_version") or finding.get("version"),
                "fixed_version": finding.get("fixed_version"),
                "status": "open",
                "raw_evidence": evidence,
                "fingerprint": fingerprint,
            })
            ingested += 1
    return ingested


def _execute_repository_job(job_id: int, payload: dict):
    current_job = get_job(job_id)
    if current_job is None or current_job["status"] in {"completed", "partial", "failed", "cancelled"}:
        return
    update_job(job_id, "running")
    try:
        request = RepoScanRequest.model_validate(payload)
        if request.repository_url:
            with tempfile.TemporaryDirectory(prefix="sentinel-repo-") as temp:
                destination = Path(temp) / "source"
                _clone_repository(request.repository_url, request.branch, destination)
                results = run_repository_scans(destination, request.scanners)
        else:
            allowed_root = Path(os.getenv("SCAN_WORKSPACE", "/workspace")).resolve()
            source = Path(request.repository_path).resolve()
            if not source.is_dir() or not source.is_relative_to(allowed_root):
                raise ValueError("Repository path must be an existing directory under SCAN_WORKSPACE.")
            results = run_repository_scans(source, request.scanners)
        serialized = [result.to_dict() for result in results]
        project_name = request.repository_url or str(Path(request.repository_path).resolve())
        scan_status = "completed" if all(result.status == "completed" for result in results) else "partial"
        scan_id = save_scan(project_name, request.branch or "", scan_status, serialized)
        try:
            _ingest_normalized_findings(project_name, serialized, "repo")
        except Exception as ingest_error:
            update_job(job_id, "partial", scan_id=scan_id,
                       error=f"Scan completed but normalized finding ingestion failed: {str(ingest_error)[:800]}")
            return
        update_job(job_id, "partial" if scan_status == "partial" else "completed", scan_id=scan_id)
    except (TimeoutError, ConnectionError, subprocess.TimeoutExpired, httpx.TransportError) as exc:
        update_job(job_id, "running", error=f"Transient scanner failure; retry is being scheduled: {str(exc)[:800]}")
        raise
    except Exception as exc:
        update_job(job_id, "failed", error=str(exc)[:1000])


@app.post("/api/v1/scans/repository", status_code=202)
def scan_repository(request: RepoScanRequest):
    if bool(request.repository_url) == bool(request.repository_path):
        raise HTTPException(status_code=400, detail="Provide exactly one of repository_url or repository_path.")
    if not request.scanners or len(request.scanners) > 8:
        raise HTTPException(status_code=400, detail="Select between one and eight scanners.")
    allowed_scanners = {"semgrep", "bandit", "gitleaks", "trivy", "ruff", "radon"}
    if any(name not in allowed_scanners for name in request.scanners):
        raise HTTPException(status_code=400, detail="One or more requested scanners are unsupported.")
    if request.repository_url:
        _validate_git_url(request.repository_url)
        project = request.repository_url
    else:
        allowed_root = Path(os.getenv("SCAN_WORKSPACE", "/workspace")).resolve()
        source = Path(request.repository_path).resolve()
        if not source.is_dir() or not source.is_relative_to(allowed_root):
            raise HTTPException(status_code=400, detail="Repository path must be an existing directory under SCAN_WORKSPACE.")
        project = str(source)
    job_id = create_job("repository", project, request.model_dump())
    task_id = submit_job(_execute_repository_job, job_id, request.model_dump())
    if not task_id:
        update_job(job_id, "failed", error="Scan queue is unavailable.")
        raise HTTPException(status_code=503, detail="Scan queue is unavailable. Retry shortly.")
    update_job(job_id, "queued", task_id=task_id)
    return {"job_id": job_id, "task_id": task_id, "status": "queued"}

def _execute_dast_job(job_id: int, payload: dict):
    current_job = get_job(job_id)
    if current_job is None or current_job["status"] in {"completed", "partial", "failed", "cancelled"}:
        return
    update_job(job_id, "running")
    try:
        request = DastScanRequest.model_validate(payload)
        result = run_zap_baseline(request.target_url, active=request.mode == "active", ajax_spider=request.ajax_spider, progress_callback=lambda message: update_job(job_id, "running", error=message))
        if result.status == "failed":
            raise RuntimeError(result.error or "DAST scanner failed.")
        serialized = [result.to_dict()]
        scan_id = save_scan(request.target_url, "", result.status, serialized)
        try:
            _ingest_normalized_findings(request.target_url, serialized, "host")
        except Exception as ingest_error:
            update_job(job_id, "partial", scan_id=scan_id,
                       error=f"DAST completed but normalized finding ingestion failed: {str(ingest_error)[:800]}")
            return
        update_job(job_id, "partial" if result.status == "partial" else "completed", scan_id=scan_id)
    except (TimeoutError, ConnectionError, subprocess.TimeoutExpired, httpx.TransportError) as exc:
        update_job(job_id, "running", error=f"Transient DAST failure; retry is being scheduled: {str(exc)[:800]}")
        raise
    except Exception as exc:
        update_job(job_id, "failed", error=str(exc)[:1000])


@app.post("/api/v1/scans/dast", status_code=202)
def scan_dast(request: DastScanRequest):
    if request.mode == "active" and not request.confirm_authorized:
        raise HTTPException(status_code=400, detail="Explicit authorization confirmation is required for active DAST.")
    if request.mode == "active" and os.getenv("DAST_ACTIVE_ENABLED", "false").lower() != "true":
        raise HTTPException(status_code=403, detail="Active DAST is disabled by the platform operator.")
    try:
        validate_dast_target(request.target_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    job_id = create_job("dast", request.target_url, request.model_dump())
    task_id = submit_job(_execute_dast_job, job_id, request.model_dump())
    if not task_id:
        update_job(job_id, "failed", error="Scan queue is unavailable.")
        raise HTTPException(status_code=503, detail="Scan queue is unavailable. Retry shortly.")
    update_job(job_id, "queued", task_id=task_id)
    return {"job_id": job_id, "task_id": task_id, "status": "queued"}


@app.get("/api/v1/jobs")
def scan_jobs():
    return {"items": list_jobs()}


@app.get("/api/v1/jobs/{job_id}")
def scan_job_detail(job_id: int):
    item = get_job(job_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    scan = get_scan(item["scan_id"]) if item.get("scan_id") else None
    return {"job": item, "scan": scan}

@app.post("/api/v1/jobs/{job_id}/rerun", status_code=202)
def rerun_scan_job(job_id: int):
    """Create a new job from a failed job's validated original request."""
    previous = get_job(job_id)
    if previous is None:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    if previous["status"] not in {"failed", "rejected", "interrupted"}:
        raise HTTPException(
            status_code=409,
            detail=f"Only failed, rejected or interrupted jobs can be rerun (current state: {previous['status']}).",
        )
    payload = previous.get("request") or {}
    if previous["kind"] == "repository":
        try:
            request = RepoScanRequest.model_validate(payload)
            if bool(request.repository_url) == bool(request.repository_path):
                raise ValueError("Stored repository request is invalid.")
            if not request.scanners or any(
                name not in {"semgrep", "bandit", "gitleaks", "trivy", "ruff", "radon"}
                for name in request.scanners
            ):
                raise ValueError("Stored scanner selection is invalid.")
            if request.repository_url:
                _validate_git_url(request.repository_url)
            else:
                allowed_root = Path(os.getenv("SCAN_WORKSPACE", "/workspace")).resolve()
                source = Path(request.repository_path).resolve()
                if not source.is_dir() or not source.is_relative_to(allowed_root):
                    raise ValueError("Stored repository path is no longer available under SCAN_WORKSPACE.")
            new_id = create_job("repository", previous["project"], request.model_dump())
            task_id = submit_job(_execute_repository_job, new_id, request.model_dump())
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail=f"Cannot rerun stored repository request: {exc}") from exc
    elif previous["kind"] == "dast":
        try:
            request = DastScanRequest.model_validate(payload)
            validate_dast_target(request.target_url)
            if request.mode == "active" and os.getenv("DAST_ACTIVE_ENABLED", "false").lower() != "true":
                raise HTTPException(status_code=403, detail="Active DAST is disabled by the platform operator.")
            if request.mode == "active" and not request.confirm_authorized:
                raise HTTPException(status_code=400, detail="Explicit authorization confirmation is required for active DAST.")
            new_id = create_job("dast", previous["project"], request.model_dump())
            task_id = submit_job(_execute_dast_job, new_id, request.model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Cannot rerun stored DAST request: {exc}") from exc
    else:
        raise HTTPException(status_code=400, detail=f"Rerun is not supported for job type '{previous['kind']}'.")
    if not task_id:
        update_job(new_id, "failed", error="Scan queue is unavailable.")
        raise HTTPException(status_code=503, detail="Scan queue is unavailable. Retry shortly.")
    update_job(new_id, "queued", task_id=task_id)
    return {"job_id": new_id, "task_id": task_id, "status": "queued", "rerun_of": job_id}

@app.post("/api/v1/jobs/{job_id}/cancel")
def cancel_scan_job(job_id: int):
    item = get_job(job_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    if item["status"] not in {"queued", "running"}:
        raise HTTPException(status_code=409, detail=f"Job cannot be cancelled from state {item['status']}.")
    task_id = item.get("task_id")
    if task_id:
        celery_app.control.revoke(task_id, terminate=True, signal="SIGTERM")
    update_job(job_id, "cancelled", error="Cancellation requested by an authorized tenant user.")
    return {"job_id": job_id, "status": "cancelled"}


@app.get("/api/v1/reviews/github/{owner}/{repo}/{number}")
def github_reviews(owner: str, repo: str, number: int):
    try:
        return fetch_pull_request_reviews(owner, repo, number)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

@app.get("/api/v1/reports/{scan_id}.sarif")
def report_sarif(scan_id: int):
    item = get_scan(scan_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    payload = build_sarif(item["project"], scan_id, item["results"])
    return Response(content=json.dumps(payload), media_type="application/sarif+json",
                    headers={"Content-Disposition": f'attachment; filename="security-assessment-{scan_id}.sarif"'})

@app.get("/api/v1/reports/{scan_id}.sbom.json")
def report_sbom(scan_id: int):
    item = get_scan(scan_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    for result in item["results"]:
        sbom = (result.get("artifacts") or {}).get("sbom_cyclonedx")
        if sbom:
            return Response(
                content=json.dumps(sbom),
                media_type="application/vnd.cyclonedx+json",
                headers={"Content-Disposition": f'attachment; filename="security-assessment-{scan_id}.sbom.json"'},
            )
    raise HTTPException(status_code=404, detail="No CycloneDX SBOM was generated for this scan.")


@app.get("/api/v1/reports/{scan_id}.pdf")
def report_pdf(scan_id: int):
    item = get_scan(scan_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    pdf = build_security_report(item["project"], item.get("revision") or "", item["results"], item.get("created_at"))
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="security-assessment-{scan_id}.pdf"'})
