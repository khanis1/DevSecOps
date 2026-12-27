"""DevSecOps API service: scanner orchestration, scan history, DAST and PR review ingestion."""
from __future__ import annotations
import os
import re
import base64
import subprocess
import tempfile
from urllib.parse import urlparse
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field
from .scanners import run_repository_scans, run_zap_baseline
from .storage import initialize, save_scan, list_scans, get_scan
from .reporting import build_security_report
from .github_reviews import fetch_pull_request_reviews
from .sarif import build_sarif
from . import settings as integration_settings
from .security import enforce_api_access
import json

app = FastAPI(title="Sentinel DevSecOps API", version="2.1.0",
              description="Unified SAST, SCA, secrets, DAST, quality and pull-request review orchestration.")
app.middleware("http")(enforce_api_access)
origins = [x.strip() for x in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",") if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True,
                   allow_methods=["GET", "POST", "PUT"], allow_headers=["*"])

class RepoScanRequest(BaseModel):
    repository_path: str | None = Field(default=None, max_length=500)
    repository_url: str | None = Field(default=None, max_length=2048)
    branch: str | None = Field(default=None, max_length=200)
    scanners: list[str] = Field(default_factory=lambda: ["semgrep", "gitleaks", "trivy", "ruff", "radon"])

def _validate_git_url(value: str) -> str:
    value = value.strip()
    allowed = integration_settings.allowed_git_hosts()
    scp = re.fullmatch(r"git@([A-Za-z0-9.-]+):([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)", value)
    if scp:
        if scp.group(1).lower() not in allowed:
            raise HTTPException(status_code=400, detail="Git host is not allowlisted.")
        return value
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.hostname.lower() not in allowed:
        raise HTTPException(status_code=400, detail="Use an HTTPS or SSH URL from an allowlisted Git host.")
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
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "https:ssh"}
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

@app.on_event("startup")
def startup():
    initialize()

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

@app.get("/api/v1/scanners")
def scanners():
    return {
        "sast": [{"id": "semgrep", "name": "Semgrep"}],
        "sca_iac": [{"id": "trivy", "name": "Trivy"}],
        "secrets": [{"id": "gitleaks", "name": "Gitleaks"}],
        "dast": [{"id": "owasp-zap", "name": "OWASP ZAP", "mode": "passive baseline", "active_mode": "opt-in"}],
        "quality": [{"id": "ruff", "name": "Ruff"}, {"id": "radon", "name": "Radon complexity and maintainability"}],
    }

@app.get("/api/v1/scans")
def scans():
    return {"items": list_scans()}

@app.get("/api/v1/scans/{scan_id}")
def scan_detail(scan_id: int):
    item = get_scan(scan_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return item

@app.post("/api/v1/scans/repository")
def scan_repository(request: RepoScanRequest):
    if bool(request.repository_url) == bool(request.repository_path):
        raise HTTPException(status_code=400, detail="Provide exactly one of repository_url or repository_path.")
    if request.repository_url:
        with tempfile.TemporaryDirectory(prefix="sentinel-repo-") as temp:
            destination = Path(temp) / "source"
            _clone_repository(request.repository_url, request.branch, destination)
            results = run_repository_scans(destination, request.scanners)
            project_name = request.repository_url
    else:
        allowed_root = Path(os.getenv("SCAN_WORKSPACE", "/workspace")).resolve()
        source = Path(request.repository_path).resolve()
        if not source.is_dir() or not source.is_relative_to(allowed_root):
            raise HTTPException(status_code=400, detail="Repository path must be an existing directory under SCAN_WORKSPACE.")
        results = run_repository_scans(source, request.scanners)
        project_name = str(source)
    serialized = [r.to_dict() for r in results]
    findings = [finding for result in serialized for finding in result["findings"]]
    status = "completed" if all(r.status == "completed" for r in results) else "partial"
    scan_id = save_scan(project_name, "", status, serialized)
    return {"scan_id": scan_id, "status": status,
            "summary": {"total": len(findings), **{
                level.lower(): sum(f["severity"] == level for f in findings)
                for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}},
            "scanners": serialized, "findings": findings}

@app.post("/api/v1/scans/dast")
def scan_dast(request: DastScanRequest):
    if request.mode == "active" and not request.confirm_authorized:
        raise HTTPException(status_code=400, detail="Explicit authorization confirmation is required for active DAST.")
    if request.mode == "active" and os.getenv("DAST_ACTIVE_ENABLED", "false").lower() != "true":
        raise HTTPException(status_code=403, detail="Active DAST is disabled by the platform operator.")
    result = run_zap_baseline(request.target_url, active=request.mode == "active")
    if result.status == "failed":
        raise HTTPException(status_code=400, detail=result.error)
    serialized = [result.to_dict()]
    scan_id = save_scan(request.target_url, "", result.status, serialized)
    return {"scan_id": scan_id, **result.to_dict()}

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

@app.get("/api/v1/reports/{scan_id}.pdf")
def report_pdf(scan_id: int):
    item = get_scan(scan_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    pdf = build_security_report(item["project"], item.get("revision") or "", item["results"])
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="security-assessment-{scan_id}.pdf"'})
