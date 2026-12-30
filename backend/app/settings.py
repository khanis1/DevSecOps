"""Encrypted, persistent integration settings for Sentinel."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx
from cryptography.fernet import Fernet, InvalidToken

DB_PATH = Path(os.getenv("DATABASE_PATH", "/data/devsecops.db"))
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$")
DEFAULTS = {
    "gitlab_url": "",
    "gitlab_token": "",
    "gitlab_credentials": [],
    "active_gitlab_credential_id": None,
    "git_allowed_hosts": [x.strip().lower() for x in os.getenv("GIT_ALLOWED_HOSTS", "github.com,gitlab.com,bitbucket.org").split(",") if x.strip()],
    "dast_target_url": "",
    "dast_allow_private_targets": False,
    "dast_allowed_hosts": [x.strip().lower() for x in os.getenv("DAST_ALLOWED_HOSTS", "").split(",") if x.strip()],
}

def _defaults():
    return {
        "gitlab_url": "",
        "gitlab_token": "",
        "gitlab_credentials": [],
        "active_gitlab_credential_id": None,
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

def _read_encrypted_payload():
    if os.getenv("DATABASE_URL"):
        from sqlalchemy import select
        from .db import SessionLocal, current_tenant
        from .models import TenantIntegrationSettings
        with SessionLocal() as session:
            row = session.scalar(select(TenantIntegrationSettings).where(
                TenantIntegrationSettings.tenant_id == current_tenant()
            ))
            if row is not None:
                return bytes(row.payload)
        # Only the configured default tenant inherits legacy global SQLite settings.
        default_tenant = os.getenv("DEFAULT_TENANT_ID", "default")
        if current_tenant() == default_tenant and DB_PATH.exists():
            with _connect() as legacy_db:
                legacy = legacy_db.execute("SELECT payload FROM app_settings WHERE id=1").fetchone()
            if legacy:
                _write_encrypted_payload(legacy[0], only_if_absent=True)
                with SessionLocal() as session:
                    migrated = session.scalar(select(TenantIntegrationSettings).where(
                        TenantIntegrationSettings.tenant_id == current_tenant()
                    ))
                    return bytes(migrated.payload) if migrated is not None else legacy[0]
        return None
    if not DB_PATH.exists():
        return None
    with _connect() as db:
        row = db.execute("SELECT payload FROM app_settings WHERE id=1").fetchone()
    return row[0] if row else None


def _write_encrypted_payload(payload: bytes, only_if_absent: bool = False):
    if os.getenv("DATABASE_URL"):
        from .db import SessionLocal, current_tenant
        from .models import TenantIntegrationSettings
        now = datetime.now(timezone.utc)
        with SessionLocal() as session:
            values = {"tenant_id": current_tenant(), "payload": payload, "updated_at": now}
            if session.bind.dialect.name == "postgresql":
                from sqlalchemy.dialects.postgresql import insert
            else:
                from sqlalchemy.dialects.sqlite import insert
            statement = insert(TenantIntegrationSettings).values(**values)
            if only_if_absent:
                statement = statement.on_conflict_do_nothing(index_elements=["tenant_id"])
            else:
                statement = statement.on_conflict_do_update(
                    index_elements=["tenant_id"],
                    set_={"payload": payload, "updated_at": now},
                )
            session.execute(statement)
            session.commit()
        return
    with _connect() as db:
        db.execute("INSERT INTO app_settings(id,payload) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", (payload,))


def _load():
    encrypted_payload = _read_encrypted_payload()
    if encrypted_payload is None:
        return _defaults()
    try:
        data = json.loads(_cipher().decrypt(encrypted_payload).decode())
    except (InvalidToken, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError("Stored integration settings cannot be decrypted; verify SETTINGS_ENCRYPTION_KEY.") from exc
    data = {**_defaults(), **data}
    credentials = data.setdefault("gitlab_credentials", [])
    if not credentials and data.get("gitlab_url") and data.get("gitlab_token"):
        legacy_id = str(uuid.uuid4())
        credentials.append({
            "id": legacy_id, "name": "Legacy GitLab connection",
            "url": data["gitlab_url"], "token": data["gitlab_token"],
            "token_type": "personal", "resource_id": "", "remote_token_id": "",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "last_validated_at": None, "last_validation_status": "not_checked",
            "last_username": None, "last_error": None,
        })
        data["active_gitlab_credential_id"] = legacy_id
    active_id = data.get("active_gitlab_credential_id")
    active = next((item for item in credentials if item.get("id") == active_id), None)
    data["gitlab_url"] = active.get("url", "") if active else ""
    data["gitlab_token"] = active.get("token", "") if active else ""
    return data

def get_settings():
    data = _load()
    return {
        "gitlab_url": data["gitlab_url"],
        "gitlab_token_configured": bool(data["gitlab_token"]),
        "gitlab_credentials": _public_gitlab_credentials(data),
        "active_gitlab_credential_id": data.get("active_gitlab_credential_id"),
        "git_allowed_hosts": data["git_allowed_hosts"],
        "dast_target_url": data["dast_target_url"],
        "dast_allow_private_targets": bool(data.get("dast_allow_private_targets", False)),
        "dast_allowed_hosts": data["dast_allowed_hosts"],
    }

def update_settings(payload: dict):
    data = _load()
    if "gitlab_url" in payload and not data.get("gitlab_credentials"):
        url = payload["gitlab_url"].strip().rstrip("/")
        if url:
            parsed = urlparse(url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.port not in (None, 443):
                raise ValueError("GitLab instance must be an HTTPS origin, for example https://gitlab.example.com.")
            _reject_unsafe_address(parsed.hostname)
            if data["gitlab_url"] and url != data["gitlab_url"] and not payload.get("gitlab_token"):
                data["gitlab_token"] = ""  # never carry a token to a different server
            data["gitlab_url"] = url
    if payload.get("gitlab_token") and not data.get("gitlab_credentials"):
        data["gitlab_token"] = payload["gitlab_token"].strip()
    if payload.get("clear_gitlab_token") and not data.get("gitlab_credentials"):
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
    for credential in data.get("gitlab_credentials", []):
        gitlab_host = urlparse(credential.get("url", "")).hostname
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
    _write_encrypted_payload(encrypted)
    return get_settings()

def allowed_git_hosts():
    return set(_load()["git_allowed_hosts"])

def allowed_dast_hosts():
    return set(_load()["dast_allowed_hosts"])

def dast_private_targets_enabled():
    return bool(_load().get("dast_allow_private_targets", False))



def _validate_gitlab_url(value: str) -> str:
    url = str(value or "").strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("GitLab URL must be an HTTPS instance URL without embedded credentials or query parameters.")
    _reject_unsafe_address(parsed.hostname)
    return url


def _reject_unsafe_address(host: str) -> None:
    """Block loopback and cloud-metadata targets. Private networks stay allowed for self-managed GitLab."""
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addresses = {ipaddress.ip_address(x[4][0].split("%")[0]) for x in socket.getaddrinfo(host, 443)}
        except OSError:
            return  # unresolvable hosts cannot receive a token
    if host.lower() == "localhost" or any(
        a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast for a in addresses
    ):
        raise ValueError("Loopback and link-local GitLab addresses are blocked.")


def _public_gitlab_credentials(data: dict | None = None):
    data = data or _load()
    active_id = data.get("active_gitlab_credential_id")
    return [{
        "id": item.get("id"), "name": item.get("name"), "url": item.get("url"),
        "token_type": item.get("token_type", "personal"),
        "resource_id": item.get("resource_id") or "",
        "remote_token_id": item.get("remote_token_id") or "",
        "token_configured": bool(item.get("token")),
        "enabled": item.get("enabled", True),
        "token_hint": ("••••" + item["token"][-4:]) if item.get("token") else "",
        "created_at": item.get("created_at"),
        "last_validated_at": item.get("last_validated_at"),
        "last_validation_status": item.get("last_validation_status", "not_checked"),
        "last_username": item.get("last_username"), "last_error": item.get("last_error"),
        "selected": item.get("id") == active_id,
    } for item in data.get("gitlab_credentials", [])]


def list_gitlab_credentials():
    data = _load()
    return {"items": _public_gitlab_credentials(data), "active_credential_id": data.get("active_gitlab_credential_id")}


def _save_data(data: dict):
    encrypted = _cipher().encrypt(json.dumps(data).encode())
    _write_encrypted_payload(encrypted)


def _credential(data: dict, credential_id: str | None = None):
    credentials = data.get("gitlab_credentials", [])
    selected_id = credential_id or data.get("active_gitlab_credential_id")
    item = next((entry for entry in credentials if entry.get("id") == selected_id), None)
    if not item and credential_id is None and credentials:
        item = next((entry for entry in credentials if entry.get("enabled", True)), None)
    if not item:
        raise ValueError("No GitLab API credential is selected. Add a credential in Settings > API Access.")
    if not item.get("enabled", True):
        raise ValueError("This GitLab API credential is disabled. Enable it or select another connection.")
    return item


def add_gitlab_credential(payload: dict):
    name = str(payload.get("name") or "").strip()
    token = str(payload.get("token") or "").strip()
    url = _validate_gitlab_url(payload.get("url", ""))
    token_type = str(payload.get("token_type") or "personal").lower()
    if not name or len(name) > 100:
        raise ValueError("Credential name is required and must be 100 characters or fewer.")
    if not token or len(token) > 4096:
        raise ValueError("A valid GitLab access token is required.")
    if token_type not in ("personal", "project", "group"):
        raise ValueError("Token type must be personal, project or group.")
    resource_id = str(payload.get("resource_id") or "").strip()
    remote_token_id = str(payload.get("remote_token_id") or "").strip()
    if token_type in ("project", "group") and (not resource_id.isdigit() or not remote_token_id.isdigit()):
        raise ValueError("Project/group tokens require their GitLab resource ID and token ID to support remote revocation.")
    data = _load()
    item = {
        "id": str(uuid.uuid4()), "name": name, "url": url, "token": token,
        "token_type": token_type, "resource_id": resource_id, "remote_token_id": remote_token_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "last_validated_at": None, "last_validation_status": "not_checked",
        "last_username": None, "last_error": None, "enabled": True,
    }
    data.setdefault("gitlab_credentials", []).append(item)
    data["active_gitlab_credential_id"] = item["id"]
    data["gitlab_url"], data["gitlab_token"] = url, token
    host = urlparse(url).hostname.lower()
    if host not in data["git_allowed_hosts"]:
        data["git_allowed_hosts"].append(host)
    _save_data(data)
    return {"credential": next(row for row in _public_gitlab_credentials(data) if row["id"] == item["id"]),
            "active_credential_id": item["id"]}


def update_gitlab_credential(credential_id: str, payload: dict):
    data = _load()
    item = next((entry for entry in data.get("gitlab_credentials", []) if entry.get("id") == credential_id), None)
    if not item:
        raise ValueError("GitLab credential was not found.")
    if "name" in payload:
        name = str(payload["name"]).strip()
        if not name or len(name) > 100:
            raise ValueError("Credential name is required and must be 100 characters or fewer.")
        item["name"] = name
    if "url" in payload:
        url = _validate_gitlab_url(payload["url"])
        if url != item.get("url") and not str(payload.get("token") or "").strip():
            raise ValueError("Enter the access token again when you change the GitLab URL.")
        item["url"] = url
    if payload.get("token"):
        item["token"] = str(payload["token"]).strip()
    if "token_type" in payload:
        token_type = str(payload["token_type"]).lower()
        if token_type not in ("personal", "project", "group"):
            raise ValueError("Token type must be personal, project or group.")
        item["token_type"] = token_type
    if "resource_id" in payload:
        item["resource_id"] = str(payload["resource_id"] or "").strip()
    if "remote_token_id" in payload:
        item["remote_token_id"] = str(payload["remote_token_id"] or "").strip()
    if item.get("token_type") in ("project", "group") and (
        not str(item.get("resource_id", "")).isdigit() or not str(item.get("remote_token_id", "")).isdigit()
    ):
        raise ValueError("Project/group tokens require their GitLab resource ID and token ID.")
    if "enabled" in payload:
        item["enabled"] = bool(payload["enabled"])
        if not item["enabled"] and data.get("active_gitlab_credential_id") == credential_id:
            fallback = next((entry for entry in data.get("gitlab_credentials", [])
                             if entry.get("id") != credential_id and entry.get("enabled", True)), None)
            data["active_gitlab_credential_id"] = fallback.get("id") if fallback else None
            data["gitlab_url"] = fallback.get("url", "") if fallback else ""
            data["gitlab_token"] = fallback.get("token", "") if fallback else ""
    host = urlparse(item.get("url", "")).hostname
    if host and host.lower() not in data["git_allowed_hosts"]:
        data["git_allowed_hosts"].append(host.lower())
    item["last_validation_status"], item["last_error"] = "not_checked", None
    _save_data(data)
    return next(row for row in _public_gitlab_credentials(data) if row["id"] == credential_id)


def select_gitlab_credential(credential_id: str):
    data = _load()
    item = _credential(data, credential_id)
    data["active_gitlab_credential_id"] = item["id"]
    data["gitlab_url"], data["gitlab_token"] = item["url"], item["token"]
    _save_data(data)
    return {"active_credential_id": item["id"], "gitlab_url": item["url"]}


def _remove_credential(data: dict, credential_id: str):
    remaining = [entry for entry in data.get("gitlab_credentials", []) if entry.get("id") != credential_id]
    if len(remaining) == len(data.get("gitlab_credentials", [])):
        raise ValueError("GitLab credential was not found.")
    data["gitlab_credentials"] = remaining
    if data.get("active_gitlab_credential_id") == credential_id:
        active = next((entry for entry in remaining if entry.get("enabled", True)), None)
        data["active_gitlab_credential_id"] = active.get("id") if active else None
    active = next((entry for entry in remaining if entry.get("id") == data.get("active_gitlab_credential_id")), None)
    data["gitlab_url"] = active.get("url", "") if active else ""
    data["gitlab_token"] = active.get("token", "") if active else ""
    return active


def delete_gitlab_credential(credential_id: str):
    data = _load()
    _remove_credential(data, credential_id)
    _save_data(data)
    return {"deleted_locally": True, "active_credential_id": data.get("active_gitlab_credential_id")}


def _gitlab_request_for_credential(item: dict, method: str, endpoint: str, params: dict | None = None):
    if not re.fullmatch(r"/api/v4/[A-Za-z0-9_./%-]+", endpoint) or ".." in endpoint:
        raise ValueError("Invalid GitLab API endpoint.")
    response = httpx.request(
        method, item["url"].rstrip("/") + endpoint,
        headers={"PRIVATE-TOKEN": item["token"], "Accept": "application/json"},
        params=params, timeout=20, follow_redirects=False,
    )
    if response.status_code == 401:
        raise ValueError("GitLab rejected this credential. Verify that the token is active and has the required scope.")
    if response.status_code == 403:
        raise ValueError("GitLab denied this operation. Check the token scope and project/group permissions.")
    if response.status_code == 404:
        raise ValueError("GitLab resource was not found or is not accessible to this credential.")
    if response.status_code not in (200, 201, 202, 204):
        raise ValueError(f"GitLab API request failed (HTTP {response.status_code}).")
    return response


def test_gitlab_credential(credential_id: str):
    data = _load()
    item = _credential(data, credential_id)
    try:
        response = _gitlab_request_for_credential(item, "GET", "/api/v4/user")
        user = response.json()
        item["last_validated_at"] = datetime.now(timezone.utc).isoformat()
        item["last_validation_status"] = "connected"
        item["last_username"], item["last_error"] = user.get("username"), None
        _save_data(data)
        return {"connected": True, "username": item.get("last_username"), "name": user.get("name"),
                "credential": next(row for row in _public_gitlab_credentials(data) if row["id"] == credential_id)}
    except (ValueError, httpx.HTTPError) as exc:
        item["last_validation_status"], item["last_error"] = "failed", str(exc)[:300]
        _save_data(data)
        raise


def revoke_gitlab_credential(credential_id: str):
    data = _load()
    item = next((entry for entry in data.get("gitlab_credentials", []) if entry.get("id") == credential_id), None)
    if not item:
        raise ValueError("GitLab credential was not found.")
    token_type = item.get("token_type", "personal")
    if token_type == "personal":
        endpoint = "/api/v4/personal_access_tokens/self"
    elif token_type == "project":
        endpoint = f"/api/v4/projects/{item['resource_id']}/access_tokens/{item['remote_token_id']}"
    else:
        endpoint = f"/api/v4/groups/{item['resource_id']}/access_tokens/{item['remote_token_id']}"
    _gitlab_request_for_credential(item, "DELETE", endpoint)
    _remove_credential(data, credential_id)
    _save_data(data)
    return {"revoked_in_gitlab": True, "removed_locally": True,
            "active_credential_id": data.get("active_gitlab_credential_id")}


def gitlab_credentials_for_host(host: str):
    data = _load()
    credentials = data.get("gitlab_credentials", [])
    active_id = data.get("active_gitlab_credential_id")
    ordered = sorted(credentials, key=lambda item: item.get("id") != active_id)
    for item in ordered:
        if item.get("enabled", True) and (urlparse(item.get("url", "")).hostname or "").lower() == host.lower():
            return item["url"], item["token"]
    return None, None


def gitlab_api_request(method: str, endpoint: str, params: dict | None = None, credential_id: str | None = None):
    data = _load()
    item = _credential(data, credential_id)
    return _gitlab_request_for_credential(item, method, endpoint, params)


def test_gitlab_connection():
    data = _load()
    item = _credential(data)
    return test_gitlab_credential(item["id"])
