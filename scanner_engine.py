"""Repository cloning and lightweight secret scanning engine."""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "__pycache__",
    "node_modules", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
}
MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_ALLOWED_GIT_HOSTS = {"github.com", "gitlab.com", "bitbucket.org"}

# Detector names are stable because they contribute to finding fingerprints.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "CRITICAL"),
    ("Private key header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "CRITICAL"),
    ("Generic API key or token", re.compile(
        r"(?i)(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-/.+=]{16,})"
    ), "HIGH"),
    ("Password assignment", re.compile(
        r"(?i)(?:password|passwd)\s*[:=]\s*['\"]([^'\"]{8,})['\"]"
    ), "HIGH"),
)
PLACEHOLDERS = {"your_api_key", "changeme", "example", "xxxxxxxx", "replace_me", "<your-token>"}


@dataclass(frozen=True)
class SecurityFinding:
    file_path: str
    finding_type: str
    severity: str
    message: str
    match_value: str
    timestamp: str
    fingerprint: str
    line_number: int

    def to_dict(self) -> dict:
        return asdict(self)


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * min(20, len(value) - 8) + value[-4:]


def _fingerprint(path: str, detector: str, line_number: int, raw_match: str) -> str:
    digest = hashlib.sha256(raw_match.encode("utf-8", "replace")).hexdigest()
    stable = f"{path.lower()}|{detector.lower()}|{line_number}|{digest}"
    return hashlib.sha256(stable.encode("utf-8")).hexdigest()


def scan_directory(root: str | Path, max_file_bytes: int = MAX_FILE_BYTES) -> list[SecurityFinding]:
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise ValueError(f"Repository directory does not exist: {root_path}")
    if max_file_bytes <= 0:
        raise ValueError("max_file_bytes must be greater than zero")

    findings: list[SecurityFinding] = []
    timestamp = datetime.now(timezone.utc).isoformat()
    for path in root_path.rglob("*"):
        try:
            relative_path = path.relative_to(root_path)
            if any(part in SKIP_DIRS for part in relative_path.parts):
                continue
            # Do not follow symlinks: a repository must not make the scanner read host files.
            if path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
            if size == 0 or size > max_file_bytes:
                continue
            raw = path.read_bytes()
            if b"\x00" in raw:
                continue
            content = raw.decode("utf-8", errors="replace")
        except (OSError, ValueError):
            continue

        relative = relative_path.as_posix()
        for line_number, line in enumerate(content.splitlines(), start=1):
            for detector, pattern, severity in SECRET_PATTERNS:
                for match in pattern.finditer(line):
                    raw_value = match.group(1) if match.lastindex else match.group(0)
                    if raw_value.strip().lower() in PLACEHOLDERS:
                        continue
                    findings.append(SecurityFinding(
                        file_path=relative,
                        finding_type="Secrets",
                        severity=severity,
                        message=f"Potential {detector.lower()} detected.",
                        match_value=_redact(raw_value),
                        timestamp=timestamp,
                        fingerprint=_fingerprint(relative, detector, line_number, raw_value),
                        line_number=line_number,
                    ))
    return findings


def _allowed_hosts() -> set[str]:
    configured = os.getenv("DEVSECOPS_ALLOWED_GIT_HOSTS", "")
    hosts = {host.strip().lower() for host in configured.split(",") if host.strip()}
    return hosts or DEFAULT_ALLOWED_GIT_HOSTS


def _validate_repository_url(repository_url: str) -> str:
    """Accept HTTPS URLs and SCP-style SSH URLs from explicitly allowed Git hosts."""
    value = repository_url.strip()
    scp_match = re.fullmatch(r"git@([A-Za-z0-9.-]+):([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?)", value)
    if scp_match:
        host = scp_match.group(1).lower()
        if host not in _allowed_hosts():
            raise ValueError(f"Git host '{host}' is not allowlisted. Configure DEVSECOPS_ALLOWED_GIT_HOSTS if required.")
        return value

    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Use an HTTPS repository URL or git@host:owner/repository.git SSH URL.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in repository URLs are prohibited. Configure a Git credential helper or SSH key.")
    if parsed.hostname.lower() not in _allowed_hosts():
        raise ValueError(f"Git host '{parsed.hostname}' is not allowlisted. Configure DEVSECOPS_ALLOWED_GIT_HOSTS if required.")
    if parsed.port not in (None, 443) or parsed.query or parsed.fragment:
        raise ValueError("Custom ports, query strings, and URL fragments are not supported.")
    if not re.fullmatch(r"/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?/?", parsed.path):
        raise ValueError("Repository URL must identify an owner and repository path.")
    return value


def clone_and_scan(repository_url: str, branch: str | None = None) -> tuple[list[SecurityFinding], str]:
    safe_url = _validate_repository_url(repository_url)
    if branch and (len(branch) > 200 or branch.startswith("-") or ".." in branch or "\\" in branch or "\x00" in branch):
        raise ValueError("Invalid branch name.")

    with tempfile.TemporaryDirectory(prefix="devsecops-scan-") as temp_dir:
        destination = Path(temp_dir) / "repository"
        command = ["git", "-c", "protocol.file.allow=never", "clone", "--depth", "1", "--no-recurse-submodules"]
        if branch:
            command.extend(["--branch", branch])
        command.extend([safe_url, str(destination)])
        env = os.environ.copy()
        env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "https:ssh"})
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False, env=env)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("Git clone timed out after 180 seconds.") from exc
        if completed.returncode:
            # Do not echo remote URLs or credentials into the UI/logs.
            detail = (completed.stderr or completed.stdout).strip().splitlines()
            safe_detail = detail[-1][:300] if detail else "Unknown Git error"
            raise RuntimeError(f"Git clone failed: {safe_detail}")
        revision = subprocess.run(
            ["git", "-C", str(destination), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=15, check=True, env=env,
        ).stdout.strip()
        return scan_directory(destination), revision


def compare_scans(current: list[SecurityFinding], previous: list[dict]) -> dict[str, list]:
    current_map = {finding.fingerprint: finding for finding in current}
    previous_map = {item.get("fingerprint"): item for item in previous if item.get("fingerprint")}
    return {
        "new": [finding for key, finding in current_map.items() if key not in previous_map],
        "resolved": [item for key, item in previous_map.items() if key not in current_map],
        "unchanged": [finding for key, finding in current_map.items() if key in previous_map],
    }
