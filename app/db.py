from __future__ import annotations

import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, UTC

from . import config

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,          -- sha256 of the cookie value; raw token never stored
    user_id     TEXT NOT NULL REFERENCES users(id),
    csrf_token  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS samples (
    id          TEXT PRIMARY KEY,
    filename    TEXT NOT NULL,             -- sanitized display name only
    sha256      TEXT NOT NULL UNIQUE,      -- duplicate submissions map to the same sample
    source_url  TEXT,                      -- as declared by the user; never fetched
    label       TEXT CHECK (label IN ('phishing', 'benign') OR label IS NULL),
    size_bytes  INTEGER NOT NULL,
    uploaded_by TEXT NOT NULL REFERENCES users(id),
    created_at  TEXT NOT NULL,
    purged_at   TEXT                       -- raw HTML deleted by the retention policy (analyses are kept)
);

CREATE TABLE IF NOT EXISTS analyses (
    id              TEXT PRIMARY KEY,
    sample_id       TEXT NOT NULL REFERENCES samples(id),
    decision        TEXT NOT NULL,         -- phishing | suspicious | benign
    score           REAL NOT NULL,
    rule_score      REAL NOT NULL,
    ml_probability  REAL,                  -- NULL when no model is loaded (rules-only mode)
    model_version   TEXT,
    ruleset_version TEXT NOT NULL,
    result_json     TEXT NOT NULL,         -- full explainable result (evidence, thresholds, reasons)
    latency_ms      REAL NOT NULL,
    created_by      TEXT NOT NULL REFERENCES users(id),
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feedback (
    id          TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(id),
    verdict     TEXT NOT NULL CHECK (verdict IN ('correct', 'false_positive', 'false_negative')),
    comment     TEXT,
    user_id     TEXT NOT NULL REFERENCES users(id),
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    id         TEXT NOT NULL UNIQUE,
    ts         TEXT NOT NULL,
    actor      TEXT,                       -- username or NULL for anonymous
    role       TEXT,
    action     TEXT NOT NULL,              -- e.g. auth.login, sample.upload, config.update
    target     TEXT,
    outcome    TEXT NOT NULL,              -- success | denied | failure
    ip         TEXT,
    details    TEXT NOT NULL,              -- redacted JSON
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL               -- sha256(prev_hash + canonical event) -> tamper-evident chain
);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;

CREATE INDEX IF NOT EXISTS idx_analyses_sample ON analyses(sample_id);
CREATE INDEX IF NOT EXISTS idx_analyses_created ON analyses(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);
"""

def now_iso():
    return datetime.now(UTC).isoformat(timespec="seconds")


def new_id():
    return str(uuid.uuid4())


def connect():
    config.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH, timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


_WRITE_LOCK = threading.Lock()


@contextmanager
def get_conn():
    with _WRITE_LOCK:
        conn = connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


@contextmanager
def read_conn():
    conn = connect()
    try:
        conn.execute("BEGIN")
        yield conn
    finally:
        conn.rollback()
        conn.close()


def init_db():
    config.SAMPLE_DIR.mkdir(parents=True, exist_ok=True)
    conn = connect()
    try:
        conn.executescript(SCHEMA)
    finally:
        conn.close()
    with get_conn() as conn:
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(samples)")}
        if "purged_at" not in cols:
            conn.execute("ALTER TABLE samples ADD COLUMN purged_at TEXT")
