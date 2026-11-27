from __future__ import annotations

import json

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .. import audit, services
from ..db import get_conn, new_id, now_iso, read_conn
from ..security.deps import client_ip, require
from ..security.passwords import hash_password, password_problems
from ..security.sessions import delete_user_sessions

router = APIRouter(prefix="/api/admin", tags=["admin"])


class UserIn(BaseModel):
    username: str = Field(pattern=r"^[a-z0-9_.-]{3,32}$")
    password: str = Field(min_length=1, max_length=256)
    role: str = Field(pattern="^(admin|analyst|viewer)$")


class UserPatch(BaseModel):
    role: str | None = Field(default=None, pattern="^(admin|analyst|viewer)$")
    disabled: bool | None = None
    confirm: bool = False


@router.get("/users")
def list_users(principal: dict = Depends(require("user:manage"))):
    with read_conn() as conn:
        rows = conn.execute("SELECT id, username, role, disabled, created_at FROM users ORDER BY created_at").fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/users")
def create_user(body: UserIn, request: Request, principal: dict = Depends(require("user:manage"))):
    problems = password_problems(body.password)
    if problems:
        raise HTTPException(422, "Password must have " + ", ".join(problems) + ".")
    with get_conn() as conn:
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (body.username,)).fetchone():
            raise HTTPException(409, "That username is taken.")
        uid = new_id()
        conn.execute("INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)", (uid, body.username, hash_password(body.password), body.role, now_iso()))
        audit.record(conn, action="user.create", actor=principal["username"], role=principal["role"], target=body.username, ip=client_ip(request), details={"role": body.role})
    return {"id": uid, "username": body.username, "role": body.role}


@router.patch("/users/{user_id}")
def update_user(user_id: str, body: UserPatch, request: Request, principal: dict = Depends(require("user:manage"))):
    if not body.confirm:
        raise HTTPException(422, "Role or status changes must be confirmed.")
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Resource not found.")
        if user_id == principal["user_id"]:
            raise HTTPException(409, "You cannot change your own role or disable yourself.")
        changes = {}
        if body.role is not None and body.role != row["role"]:
            conn.execute("UPDATE users SET role = ? WHERE id = ?", (body.role, user_id))
            changes["role"] = {"from": row["role"], "to": body.role}
        if body.disabled is not None and bool(row["disabled"]) != body.disabled:
            conn.execute("UPDATE users SET disabled = ? WHERE id = ?", (int(body.disabled), user_id))
            changes["disabled"] = {"from": bool(row["disabled"]), "to": body.disabled}
        if changes:
            delete_user_sessions(conn, user_id)
            audit.record(conn, action="user.update", actor=principal["username"], role=principal["role"], target=row["username"], ip=client_ip(request), details=changes)
    return {"id": user_id, "changes": changes}


@router.get("/audit")
def list_audit(action: str | None = None, outcome: str | None = None, actor: str | None = None, limit: int = 100, offset: int = 0, principal: dict = Depends(require("audit:read"))):
    limit, offset = max(1, min(limit, 500)), max(0, offset)
    where, params = [], []
    for col, val in (("action", action), ("outcome", outcome), ("actor", actor)):
        if val:
            where.append(f"{col} = ?")
            params.append(val[:64])
    sql = "SELECT * FROM audit_events" + (" WHERE " + " AND ".join(where) if where else "")  # noqa: S608  # nosec B608
    sql += " ORDER BY seq DESC LIMIT ? OFFSET ?"
    with read_conn() as conn:
        rows = conn.execute(sql, params + [limit, offset]).fetchall()
    return {"items": [{**dict(r), "details": json.loads(r["details"])} for r in rows]}


@router.get("/audit/verify")
def verify_audit(request: Request, principal: dict = Depends(require("audit:read"))):
    with get_conn() as conn:
        result = audit.verify_chain(conn)
        audit.record(conn, action="audit.verify", actor=principal["username"], role=principal["role"], ip=client_ip(request), outcome="success" if result["valid"] else "failure", details=result)
    return result


@router.get("/model")
def get_model(principal: dict = Depends(require("config:read"))):
    return services.model_info()


@router.post("/model/reload")
def reload_model(request: Request, confirm: bool = Body(False, embed=True), principal: dict = Depends(require("config:write"))):
    if not confirm:
        raise HTTPException(422, "Reloading the model must be confirmed.")
    status = services.load_model()
    with get_conn() as conn:
        audit.record(conn, action="model.reload", actor=principal["username"], role=principal["role"], ip=client_ip(request),
                     outcome="success" if status == "loaded" else "failure",
                     details={"status": status, "version": services.model_info().get("version")})
    return services.model_info()


@router.post("/samples/purge")
def purge_samples(request: Request, older_than_days: int = Body(ge=0, le=3650), confirm: bool = Body(False), principal: dict = Depends(require("config:write"))):
    if not confirm:
        raise HTTPException(422, "Purging stored pages must be confirmed.")
    with get_conn() as conn:
        purged = services.purge_raw_pages(conn, older_than_days)
        audit.record(conn, action="sample.purge", actor=principal["username"], role=principal["role"], ip=client_ip(request), details={"older_than_days": older_than_days, "purged": purged})
    return {"purged": purged, "older_than_days": older_than_days}
