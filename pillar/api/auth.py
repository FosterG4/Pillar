"""Bearer-token authentication for the Pillar REST API.

The API is a security control plane: it can scan files, restore quarantined
malware and change WAF policy. It therefore refuses to serve at all without a
configured token, and compares tokens in constant time.
"""

from __future__ import annotations

import secrets

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from pillar.config import Settings

#: ``auto_error=False`` so a missing header reaches our own handler and gets a
#: consistent JSON body plus the ``WWW-Authenticate`` challenge.
_bearer = HTTPBearer(auto_error=False, description="Pillar API token")


def get_settings(request: Request) -> Settings:
    """Settings from the application state (set once at startup)."""
    settings: Settings = request.app.state.pillar.settings
    return settings


def require_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    settings: Settings = Depends(get_settings),
) -> None:
    """Reject the request unless it carries the configured bearer token."""
    expected = settings.api_token.get_secret_value()
    if not expected:
        # Fail closed: an unauthenticated control plane is worse than no API.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API token is not configured; refusing to serve requests",
        )
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    # Constant-time comparison: a timing oracle on a security token is a real bug.
    if not secrets.compare_digest(credentials.credentials, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )
