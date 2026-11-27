from __future__ import annotations

from fastapi import HTTPException, Request

from .. import audit
from ..db import read_conn
from .sessions import COOKIE_NAME, csrf_matches, load_session

PERMISSIONS: dict[str, set[str]] = {
    "viewer": {"result:read"},
    "analyst": {"result:read", "sample:read", "sample:write", "analysis:run", "feedback:write", "export:run"},
    "admin": {
        "result:read", "sample:read", "sample:write", "analysis:run", "feedback:write", "export:run",
        "config:read", "config:write", "user:manage", "audit:read",
    },
}

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def can(principal, permission):
    return permission in PERMISSIONS.get(principal["role"], set())


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def get_principal(request: Request) -> dict:
    token = request.cookies.get(COOKIE_NAME)
    with read_conn() as conn:
        row = load_session(conn, token, purge=False)
    if row is None:
        raise HTTPException(401, "Please sign in.")
    principal = {"user_id": row["user_id"], "username": row["username"], "role": row["role"], "csrf_token": row["csrf_token"]}

    if request.method in UNSAFE_METHODS and not csrf_matches(principal["csrf_token"], request.headers.get("X-CSRF-Token")):
        audit.record_separately(action="security.csrf_failed", outcome="denied", actor=principal["username"], role=principal["role"], target=request.url.path, ip=client_ip(request))
        raise HTTPException(403, "Request could not be verified. Refresh and try again.")
    return principal


def require(permission: str):
    def _dep(request: Request) -> dict:
        principal = get_principal(request)
        if not can(principal, permission):
            audit.record_separately(
                action="authz.denied", outcome="denied", actor=principal["username"], role=principal["role"],
                target=f"{request.method} {request.url.path}", ip=client_ip(request),
                details={"permission": permission},
            )
            raise HTTPException(403, "You are not permitted to perform this action.")
        return principal

    return _dep
