"""SQLite слой — само стандартната библиотека (sqlite3)."""
from __future__ import annotations

import sqlite3
import time

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    username         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash    TEXT NOT NULL,
    totp_secret_enc  TEXT,              -- активен TOTP ключ, криптиран с Fernet
    totp_pending_enc TEXT,              -- ключ в процес на активиране
    totp_last_step   INTEGER NOT NULL DEFAULT -1,  -- последна приета стъпка T (anti-replay)
    failed_attempts  INTEGER NOT NULL DEFAULT 0,   -- последователни неуспешни опити
    locked_until     INTEGER NOT NULL DEFAULT 0,   -- временно заключване (Unix време)
    hard_locked      INTEGER NOT NULL DEFAULT 0,   -- 1 след 100 поредни грешки
    created_at       INTEGER NOT NULL,
    last_login_at    INTEGER
);
CREATE TABLE IF NOT EXISTS backup_codes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hmac TEXT NOT NULL,
    used_at   INTEGER
);
CREATE TABLE IF NOT EXISTS events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    ts      INTEGER NOT NULL,
    ip      TEXT,
    event   TEXT NOT NULL,
    detail  TEXT
);
"""


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    get_db().executescript(SCHEMA)


def log_event(user_id: int | None, event: str, ip: str | None, detail: str = "") -> None:
    db = get_db()
    db.execute("INSERT INTO events (user_id, ts, ip, event, detail) VALUES (?, ?, ?, ?, ?)",
               (user_id, int(time.time()), ip, event, detail))
    db.commit()
