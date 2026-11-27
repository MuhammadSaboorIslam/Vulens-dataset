from __future__ import annotations

import hashlib
import json
import logging
import threading

from datetime import UTC

from fastapi import HTTPException

from engine import model as model_mod
from engine.pipeline import analyze

from . import audit
from . import config
from .db import new_id, now_iso

log = logging.getLogger("vulens")

_model_lock = threading.Lock()
_model: model_mod.LoadedModel | None = None
_model_status = "not_loaded"


def load_model():
    global _model, _model_status
    with _model_lock:
        try:
            _model = model_mod.load(config.MODEL_PATH, config.MODEL_SHA256)
            _model_status = "loaded" if _model else "missing"
        except model_mod.ModelIntegrityError as exc:
            log.error("Model integrity check failed: %s", exc)
            _model, _model_status = None, "integrity_failed"
        except Exception:
            log.exception("Model could not be loaded")
            _model, _model_status = None, "load_failed"
    return _model_status


def model_info():
    if _model is None:
        return {"status": _model_status, "version": None}
    meta = {k: v for k, v in _model.meta.items() if k not in {"feature_order"}}
    return {"status": _model_status, **meta}


def sample_path(sha256):
    return config.SAMPLE_DIR / f"{sha256}.html.txt"


def store_sample(conn, *, filename, html, size, source_url, label, user_id):
    digest = hashlib.sha256(html.encode("utf-8", errors="replace")).hexdigest()
    existing = conn.execute("SELECT * FROM samples WHERE sha256 = ?", (digest,)).fetchone()
    if existing:
        row = dict(existing)
        changes = {}
        if row.get("purged_at"):
            sample_path(digest).write_text(html, encoding="utf-8")
            conn.execute("UPDATE samples SET purged_at = NULL WHERE id = ?", (row["id"],))
            row["purged_at"] = None
        if source_url and source_url != row["source_url"]:
            changes["source_url"] = {"from": row["source_url"], "to": source_url}
        if label and label != row["label"]:
            changes["label"] = {"from": row["label"], "to": label}
        if changes:
            conn.execute("UPDATE samples SET source_url = COALESCE(?, source_url), label = COALESCE(?, label) WHERE id = ?", (source_url, label, row["id"]))
            audit.record(conn, action="sample.update", actor=None, target=row["id"], details=changes)
            row = dict(conn.execute("SELECT * FROM samples WHERE id = ?", (row["id"],)).fetchone())
        return row, True
    sample_id = new_id()
    config.SAMPLE_DIR.mkdir(parents=True, exist_ok=True)
    sample_path(digest).write_text(html, encoding="utf-8")
    conn.execute(
        """INSERT INTO samples (id, filename, sha256, source_url, label, size_bytes, uploaded_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (sample_id, filename, digest, source_url, label, size, user_id, now_iso()),
    )
    row = conn.execute("SELECT * FROM samples WHERE id = ?", (sample_id,)).fetchone()
    return dict(row), False


def save_analysis(conn, sample, result, user_id, username, role, ip):
    analysis_id = new_id()
    created = now_iso()
    conn.execute(
        """INSERT INTO analyses (id, sample_id, decision, score, rule_score, ml_probability, model_version,
               ruleset_version, result_json, latency_ms, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (analysis_id, sample["id"], result["decision"], result["score"], result["rules"]["score"],
         result["ml"]["probability"] if result["ml"] else None, result["versions"]["model"],
         result["versions"]["rules"], json.dumps(result), result["latency_ms"], user_id, created),
    )
    audit.record(conn, action="analysis.decision", actor=username, role=role, target=analysis_id, ip=ip,
                 details={"sample_id": sample["id"], "decision": result["decision"], "score": result["score"],
                          "rules_fired": [r["id"] for r in result["rules"]["fired"]],
                          "model_version": result["versions"]["model"]})
    return {"id": analysis_id, "sample_id": sample["id"], "created_at": created, **result}


def run_analysis(conn, sample, user_id, username, role, ip):
    html = read_sample_html(sample)
    return save_analysis(conn, sample, analyze(html, sample["source_url"], config.DETECTION, _model), user_id, username, role, ip)


def purge_raw_pages(conn, older_than_days):
    from datetime import datetime, timedelta
    cutoff = (datetime.now(UTC) - timedelta(days=older_than_days)).isoformat(timespec="seconds")
    rows = conn.execute("SELECT id, sha256 FROM samples WHERE created_at <= ? AND purged_at IS NULL", (cutoff,)).fetchall()
    for r in rows:
        sample_path(r["sha256"]).unlink(missing_ok=True)
        conn.execute("UPDATE samples SET purged_at = ? WHERE id = ?", (now_iso(), r["id"]))
    return len(rows)


def read_sample_html(sample):
    if sample.get("purged_at"):
        raise HTTPException(410, "The stored page was deleted by the retention policy; upload it again to re-analyse.")
    return sample_path(sample["sha256"]).read_text(encoding="utf-8")
