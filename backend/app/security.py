"""API access controls for Sentinel.

Set API_ACCESS_TOKEN to a randomly generated value of at least 32 characters.
A token is required by default. For local development only, ALLOW_UNAUTHENTICATED=true
disables it; production mode ignores that setting.
"""
from __future__ import annotations

import hmac
import os

from fastapi import Request
from fastapi.responses import JSONResponse


def access_token_configured() -> bool:
    return bool(os.getenv("API_ACCESS_TOKEN", "").strip())


async def enforce_api_access(request: Request, call_next):
    path = request.url.path
    if request.method == "OPTIONS":  # CORS preflight carries no credentials
        return await call_next(request)
    protected = path.startswith("/api/v1/") or path in {"/docs", "/redoc", "/openapi.json"}
    if not protected:
        return await call_next(request)

    expected = os.getenv("API_ACCESS_TOKEN", "").strip()
    production = os.getenv("APP_ENV", "development").lower() == "production"

    if not expected:
        if not production and os.getenv("ALLOW_UNAUTHENTICATED", "").lower() == "true":
            return await call_next(request)
        return JSONResponse(
            status_code=503,
            content={"detail": "API_ACCESS_TOKEN is not configured on the server."},
        )

    if len(expected) < 32:
        return JSONResponse(
            status_code=503,
            content={"detail": "API_ACCESS_TOKEN must contain at least 32 characters."},
        )

    authorization = request.headers.get("authorization", "")
    supplied = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    if not supplied:
        supplied = request.headers.get("x-api-key", "")

    if not supplied or not hmac.compare_digest(supplied, expected):
        return JSONResponse(status_code=401, content={"detail": "Valid API access token required."})

    return await call_next(request)
