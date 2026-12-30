"""API authentication and tenant context resolution."""
from __future__ import annotations
import hmac
import json
import os
from fastapi import Request
from fastapi.responses import JSONResponse
from .db import set_tenant, reset_tenant


def access_token_configured() -> bool:
    return bool(os.getenv("API_ACCESS_TOKEN", "").strip() or os.getenv("TENANT_API_TOKENS", "").strip())


def _tenant_tokens() -> dict[str, str]:
    raw = os.getenv("TENANT_API_TOKENS", "").strip()
    if raw:
        try:
            value = json.loads(raw)
            if isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
                return value
        except json.JSONDecodeError:
            return {}
    token = os.getenv("API_ACCESS_TOKEN", "").strip()
    return {"default": token} if token else {}


async def enforce_api_access(request: Request, call_next):
    path = request.url.path
    if request.method == "OPTIONS":
        return await call_next(request)
    protected = path.startswith("/api/v1/") or path in {"/docs", "/redoc", "/openapi.json"}
    if not protected:
        return await call_next(request)
    tokens = _tenant_tokens()
    production = os.getenv("APP_ENV", "development").lower() == "production"
    if not tokens:
        if not production and os.getenv("ALLOW_UNAUTHENTICATED", "").lower() == "true":
            tenant = os.getenv("DEFAULT_TENANT_ID", "default")
            token = set_tenant(tenant)
            try:
                request.state.tenant_id = tenant
                return await call_next(request)
            finally:
                reset_tenant(token)
        return JSONResponse(status_code=503, content={"detail": "API access credentials are not configured."})
    authorization = request.headers.get("authorization", "")
    supplied = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    if not supplied:
        supplied = request.headers.get("x-api-key", "")
    tenant = next((tenant_id for tenant_id, secret in tokens.items()
                   if len(secret) >= 32 and hmac.compare_digest(supplied, secret)), None)
    if tenant is None:
        if any(len(secret) < 32 for secret in tokens.values()):
            return JSONResponse(status_code=503, content={"detail": "Every tenant API token must contain at least 32 characters."})
        return JSONResponse(status_code=401, content={"detail": "Valid API access token required."})
    token = set_tenant(tenant)
    try:
        request.state.tenant_id = tenant
        return await call_next(request)
    finally:
        reset_tenant(token)
