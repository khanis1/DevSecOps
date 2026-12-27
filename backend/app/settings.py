"""Encrypted, persistent integration settings for Sentinel."""
from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path
from urllib.parse import urlparse

import httpx
from cryptography.fernet import Fernet, InvalidToken

DB_PATH = Path(os.getenv("DATABASE_PATH", "/data/devsecops.db"))
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$")
DEFAULTS = {
    "gitlab_url": "",
    "gitlab_token": "",
    "git_allowed_hosts": [x.strip().lower() for x in os.getenv("GIT_ALLOWED_HOSTS", "github.com,gitlab.com,bitbucket.org").split(",") if x.strip()],
    "dast_target_url": "",
    "dast_allow_private_targets": False,
    "dast_allowed_hosts": [x.strip().lower() for x in os.getenv("DAST_ALLOWED_HOSTS", "").split(",") if x.strip()],
}

def _defaults():
    return {
        "gitlab_url": "",
        "gitlab_token": "",
        "git_allowed_hosts": [x.strip().lower() for x in os.getenv("GIT_ALLOWED_HOSTS", "github.com,gitlab.com,bitbucket.org").split(",") if x.strip()],
        "dast_target_url": "",
        "dast_allow_private_targets": False,
        "dast_allowed_hosts": [x.strip().lower() for x in os.getenv("DAST_ALLOWED_HOSTS", "").split(",") if x.strip()],
    }

def _cipher():
    key = os.getenv("SETTINGS_ENCRYPTION_KEY", "").strip()
    if not key:
        raise RuntimeError("SETTINGS_ENCRYPTION_KEY is required to store integration credentials.")
    try:
        return Fernet(key.encode())
    except (ValueError, TypeError) as exc:
        raise RuntimeError("SETTINGS_ENCRYPTION_KEY must be a valid Fernet key.") from exc

def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=20)
    db.execute("PRAGMA busy_timeout=20000")
    db.execute("CREATE TABLE IF NOT EXISTS app_settings (id INTEGER PRIMARY KEY CHECK(id=1), payload BLOB NOT NULL)")
    return db

def _load():
    if not DB_PATH.exists():
        return _defaults()
    with _connect() as db:
        row = db.execute("SELECT payload FROM app_settings WHERE id=1").fetchone()
    if not row:
        return _defaults()
    try:
        data = json.loads(_cipher().decrypt(row[0]).decode())
    except (InvalidToken, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError("Stored integration settings cannot be decrypted; verify SETTINGS_ENCRYPTION_KEY.") from exc
    return {**_defaults(), **data}

def get_settings():
    data = _load()
    return {
        "gitlab_url": data["gitlab_url"],
        "gitlab_token_configured": bool(data["gitlab_token"]),
        "git_allowed_hosts": data["git_allowed_hosts"],
        "dast_target_url": data["dast_target_url"],
        "dast_allow_private_targets": bool(data.get("dast_allow_private_targets", False)),
        "dast_allowed_hosts": data["dast_allowed_hosts"],
    }

def update_settings(payload: dict):
    data = _load()
    if "gitlab_url" in payload:
        url = payload["gitlab_url"].strip().rstrip("/")
        if url:
            parsed = urlparse(url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.port not in (None, 443):
                raise ValueError("GitLab instance must be an HTTPS origin, for example https://gitlab.example.com.")
            data["gitlab_url"] = url
    if payload.get("gitlab_token"):
        data["gitlab_token"] = payload["gitlab_token"].strip()
    if payload.get("clear_gitlab_token"):
        data["gitlab_token"] = ""
    for key in ("git_allowed_hosts", "dast_allowed_hosts"):
        if key in payload:
            values = payload[key]
            if not isinstance(values, list):
                raise ValueError(f"{key} must be a list of hostnames.")
            cleaned = []
            for item in values:
                host = str(item).strip().lower().rstrip(".")
                if not HOST_RE.fullmatch(host):
                    raise ValueError(f"Invalid hostname in {key}: {host}")
                if host not in cleaned:
                    cleaned.append(host)
            data[key] = cleaned
    gitlab_host = urlparse(data["gitlab_url"]).hostname if data["gitlab_url"] else None
    if gitlab_host and gitlab_host.lower() not in data["git_allowed_hosts"]:
        data["git_allowed_hosts"].append(gitlab_host.lower())
    if "dast_allow_private_targets" in payload:
        data["dast_allow_private_targets"] = bool(payload["dast_allow_private_targets"])
    if "dast_target_url" in payload:
        target = payload["dast_target_url"].strip()
        if target:
            parsed = urlparse(target)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
                raise ValueError("DAST server URL must be a valid HTTP(S) URL without embedded credentials.")
            if parsed.hostname.lower() not in data["dast_allowed_hosts"]:
                raise ValueError("Add the DAST server hostname to the DAST allowlist before saving it.")
        data["dast_target_url"] = target
    encrypted = _cipher().encrypt(json.dumps(data).encode())
    with _connect() as db:
        db.execute("INSERT INTO app_settings(id,payload) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", (encrypted,))
    return get_settings()

def allowed_git_hosts():
    return set(_load()["git_allowed_hosts"])

def allowed_dast_hosts():
    return set(_load()["dast_allowed_hosts"])

def dast_private_targets_enabled():
    return bool(_load().get("dast_allow_private_targets", False))

def gitlab_credentials_for_host(host: str):
    data = _load()
    parsed = urlparse(data["gitlab_url"])
    if parsed.hostname and parsed.hostname.lower() == host.lower() and data["gitlab_token"]:
        return data["gitlab_url"], data["gitlab_token"]
    return None, None

def test_gitlab_connection():
    data = _load()
    if not data["gitlab_url"] or not data["gitlab_token"]:
        raise ValueError("Save a GitLab instance URL and access token first.")
    response = httpx.get(data["gitlab_url"] + "/api/v4/user",
                         headers={"PRIVATE-TOKEN": data["gitlab_token"]},
                         timeout=15, follow_redirects=False)
    if response.status_code != 200:
        raise ValueError(f"GitLab rejected the token or URL (HTTP {response.status_code}).")
    user = response.json()
    return {"connected": True, "username": user.get("username"), "name": user.get("name")}


def gitlab_api_request(method: str, endpoint: str, params: dict | None = None):
    """Call GitLab's v4 API using the encrypted operator token; never return credentials."""
    data = _load()
    base = data.get("gitlab_url", "").rstrip("/")
    token = data.get("gitlab_token", "")
    if not base or not token:
        raise ValueError("Configure and save a GitLab API token first.")
    if not re.fullmatch(r"/api/v4/[A-Za-z0-9_./%-]+", endpoint) or ".." in endpoint:
        raise ValueError("Invalid GitLab API endpoint.")
    response = httpx.request(
        method, base + endpoint,
        headers={"PRIVATE-TOKEN": token, "Accept": "application/json"},
        params=params, timeout=20, follow_redirects=False,
    )
    if response.status_code == 401:
        raise ValueError("GitLab rejected the configured token. Verify it is valid and has the api scope.")
    if response.status_code == 403:
        raise ValueError("GitLab denied this operation. The token needs api scope and sufficient project permissions.")
    if response.status_code == 404:
        raise ValueError("GitLab project or access token was not found, or your account cannot access it.")
    if response.status_code not in (200, 201, 202, 204):
        raise ValueError(f"GitLab API request failed (HTTP {response.status_code}).")
    return response
