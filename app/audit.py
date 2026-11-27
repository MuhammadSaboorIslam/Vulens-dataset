import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets as _secrets
from .db import new_id, now_iso

GENESIS = "0" * 64

_SECRET_KEYS = re.compile(r"pass(word)?|secret|token|csrf|cookie|session|authorization|api[_-]?key", re.I)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_MAX_STR = 200


def redact(value):
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if _SECRET_KEYS.search(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value][:50]
    if isinstance(value, str):
        v = _EMAIL.sub("[email]", value)
        return v if len(v) <= _MAX_STR else v[:_MAX_STR] + "…"
    return value


def _canonical(event):
    return json.dumps(event, sort_keys=True, separators=(",", ":"))


_KEY = None


def _key():
    global _KEY
    if _KEY is None:
        from . import config
        path = config.SECRET_DIR / "audit.key"
        if not path.exists():
            config.SECRET_DIR.mkdir(parents=True, exist_ok=True)
            path.write_text(_secrets.token_hex(32), encoding="utf-8")
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
        _KEY = bytes.fromhex(path.read_text(encoding="utf-8").strip())
    return _KEY


def _event_hash(prev_hash, event):
    return hmac.new(_key(), (prev_hash + _canonical(event)).encode("utf-8"), hashlib.sha256).hexdigest()


def record(conn, action, outcome="success", actor=None, role=None, target=None, ip=None, details=None):
    last = conn.execute("SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    prev_hash = last["hash"] if last else GENESIS
    event = {
        "id": new_id(),
        "ts": now_iso(),
        "actor": actor,
        "role": role,
        "action": action,
        "target": target,
        "outcome": outcome,
        "ip": ip,
        "details": json.dumps(redact(details or {}), sort_keys=True),
    }
    h = _event_hash(prev_hash, event)
    conn.execute(
        """INSERT INTO audit_events (id, ts, actor, role, action, target, outcome, ip, details, prev_hash, hash)
           VALUES (:id, :ts, :actor, :role, :action, :target, :outcome, :ip, :details, :prev_hash, :hash)""",
        {**event, "prev_hash": prev_hash, "hash": h},
    )
    return event["id"]


def record_separately(**kwargs):
    from .db import get_conn

    with get_conn() as conn:
        record(conn, **kwargs)


def verify_chain(conn):
    prev = GENESIS
    count = 0
    for row in conn.execute("SELECT * FROM audit_events ORDER BY seq ASC"):
        event = {k: row[k] for k in ("id", "ts", "actor", "role", "action", "target", "outcome", "ip", "details")}
        if row["prev_hash"] != prev or _event_hash(prev, event) != row["hash"]:
            return {"valid": False, "events_checked": count, "broken_at_seq": row["seq"], "head": None}
        prev = row["hash"]
        count += 1
    return {"valid": True, "events_checked": count, "broken_at_seq": None, "head": prev}
