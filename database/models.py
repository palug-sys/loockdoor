"""Modele danych i schemat SQLite."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = 1

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    vault_id TEXT,
    details TEXT,
    actor TEXT NOT NULL DEFAULT 'local'
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_events(event);
CREATE INDEX IF NOT EXISTS idx_audit_severity ON audit_events(severity);

CREATE TABLE IF NOT EXISTS otp_challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    purpose TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    invalidated INTEGER NOT NULL DEFAULT 0,
    used_at REAL
);
CREATE INDEX IF NOT EXISTS idx_otp_lookup
    ON otp_challenges(purpose, used, invalidated, created_at DESC);

CREATE TABLE IF NOT EXISTS otp_sends (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    purpose TEXT NOT NULL,
    ts REAL NOT NULL,
    success INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_otp_sends_ts ON otp_sends(ts);

CREATE TABLE IF NOT EXISTS login_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_failures_ts ON login_failures(ts);

CREATE TABLE IF NOT EXISTS backups (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    vault_ids TEXT NOT NULL DEFAULT '[]',
    verified_at TEXT
);
"""


@dataclass(slots=True)
class AuditEvent:
    id: int
    ts: str
    event: str
    severity: str
    vault_id: str | None
    details: str | None
    actor: str

    @classmethod
    def from_row(cls, row: Any) -> "AuditEvent":
        return cls(
            id=row["id"],
            ts=row["ts"],
            event=row["event"],
            severity=row["severity"],
            vault_id=row["vault_id"],
            details=row["details"],
            actor=row["actor"],
        )


@dataclass(slots=True)
class BackupRecord:
    id: str
    filename: str
    created_at: str
    size: int
    sha256: str
    vault_ids: str
    verified_at: str | None

    @classmethod
    def from_row(cls, row: Any) -> "BackupRecord":
        return cls(
            id=row["id"],
            filename=row["filename"],
            created_at=row["created_at"],
            size=row["size"],
            sha256=row["sha256"],
            vault_ids=row["vault_ids"],
            verified_at=row["verified_at"],
        )
