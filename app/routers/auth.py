from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response

from .. import audit, config
from ..db import get_conn
from ..security.deps import PERMISSIONS, client_ip, get_principal
from ..security.passwords import hash_password, password_problems, verify_password
from ..security.ratelimit import RateLimiter
from ..security.sessions import COOKIE_NAME, _hash, create_session, delete_session, purge_expired

router = APIRouter(prefix="/api/auth", tags=["auth"])
login_limiter = RateLimiter(config.LOGIN_RATE_LIMIT, 60)
spray_limiter = RateLimiter(config.LOGIN_RATE_LIMIT * 4, 60)


@router.post("/login")
def login(request: Request, response: Response, username: str = Body(min_length=1, max_length=64), password: str = Body(min_length=1, max_length=256)):
    ip = client_ip(request)
    username = username.strip().lower()
    if not spray_limiter.allow(f"{ip}") or not login_limiter.allow(f"{ip}:{username}"):
        audit.record_separately(action="auth.login", outcome="denied", actor=username, ip=ip, details={"reason": "rate_limited"})
        raise HTTPException(429, "Too many requests. Please wait and try again.")

    with get_conn() as conn:
        purge_expired(conn)
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        ok = verify_password(user["password_hash"] if user else None, password)
        if not ok or user["disabled"]:
            audit.record(conn, action="auth.login", outcome="failure", actor=username, ip=ip, details={"reason": "bad_credentials" if not ok else "disabled"})
            conn.commit()
            raise HTTPException(401, "Invalid username or password.")
        token, csrf = create_session(conn, user["id"])
        audit.record(conn, action="auth.login", actor=user["username"], role=user["role"], ip=ip)

    response.set_cookie(COOKIE_NAME, token, httponly=True, samesite="strict", secure=config.COOKIE_SECURE, max_age=config.SESSION_TTL_MINUTES * 60, path="/")
    return {"username": user["username"], "role": user["role"], "csrf_token": csrf, "permissions": sorted(PERMISSIONS[user["role"]]), "session_ttl_minutes": config.SESSION_TTL_MINUTES}


@router.post("/logout")
def logout(request: Request, response: Response, principal: dict = Depends(get_principal)):
    with get_conn() as conn:
        delete_session(conn, request.cookies.get(COOKIE_NAME))
        audit.record(conn, action="auth.logout", actor=principal["username"], role=principal["role"], ip=client_ip(request))
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/me")
def me(principal: dict = Depends(get_principal)):
    return {"username": principal["username"], "role": principal["role"], "csrf_token": principal["csrf_token"], "permissions": sorted(PERMISSIONS[principal["role"]])}


@router.post("/password")
def change_password(request: Request, current_password: str = Body(min_length=1, max_length=256), new_password: str = Body(min_length=1, max_length=256), principal: dict = Depends(get_principal)):
    ip = client_ip(request)
    if not login_limiter.allow(f"pwchange:{principal['user_id']}"):
        raise HTTPException(429, "Too many requests. Please wait and try again.")
    problems = password_problems(new_password)
    if problems:
        raise HTTPException(422, "New password must have " + ", ".join(problems) + ".")
    if new_password == current_password:
        raise HTTPException(422, "New password must differ from the current one.")
    with get_conn() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (principal["user_id"],)).fetchone()
        if not verify_password(row["password_hash"], current_password):
            audit.record(conn, action="auth.password_change", outcome="failure", actor=principal["username"], role=principal["role"], ip=ip, details={"reason": "wrong_current_password"})
            conn.commit()
            raise HTTPException(401, "Current password is incorrect.")
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password), principal["user_id"]))
        current = request.cookies.get(COOKIE_NAME) or ""
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (principal["user_id"], _hash(current)))
        audit.record(conn, action="auth.password_change", actor=principal["username"], role=principal["role"], ip=ip)
    return {"ok": True}
