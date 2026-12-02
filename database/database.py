"""Warstwa dostępu do lokalnej bazy SQLite.

Baza zawiera wyłącznie dane operacyjne: ustawienia, dziennik zdarzeń (bez nazw
plików i sekretów), zaszyfrowane skróty kodów OTP oraz metadane kopii zapasowych.
Nie przechowujemy tu kluczy szyfrujących ani haseł.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterator, Sequence

from database.models import SCHEMA, SCHEMA_VERSION, AuditEvent, BackupRecord


class Database:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._write_lock = threading.RLock()

    # ------------------------------------------------------------------ core
    @contextlib.contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(
            str(self.path), timeout=30.0, isolation_level="DEFERRED"
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 30000")
            yield conn
        finally:
            conn.close()

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self._write_lock, self.connection() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = FULL")
            conn.executescript(SCHEMA)
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES('version', ?)",
                (str(SCHEMA_VERSION),),
            )
            conn.commit()
        with contextlib.suppress(OSError):
            self.path.chmod(0o600)

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        with self._write_lock, self.connection() as conn:
            cursor = conn.execute(sql, tuple(params))
            conn.commit()
            return cursor.lastrowid or 0

    def executemany(self, sql: str, seq: Sequence[Sequence[Any]]) -> None:
        with self._write_lock, self.connection() as conn:
            conn.executemany(sql, seq)
            conn.commit()

    def fetchone(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        with self.connection() as conn:
            return conn.execute(sql, tuple(params)).fetchone()

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self.connection() as conn:
            return list(conn.execute(sql, tuple(params)).fetchall())

    # -------------------------------------------------------------- settings
    def get_setting(self, key: str, default: str | None = None) -> str | None:
        row = self.fetchone("SELECT value FROM app_settings WHERE key = ?", (key,))
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        from core.security import utc_now_iso

        self.execute(
            """
            INSERT INTO app_settings(key, value, updated_at) VALUES(?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
            """,
            (key, value, utc_now_iso()),
        )

    def get_int_setting(self, key: str, default: int) -> int:
        value = self.get_setting(key)
        try:
            return int(value) if value is not None else default
        except (TypeError, ValueError):
            return default

    # ----------------------------------------------------------------- audit
    def insert_audit(
        self,
        *,
        ts: str,
        event: str,
        severity: str,
        vault_id: str | None,
        details: str | None,
        actor: str,
    ) -> int:
        return self.execute(
            """
            INSERT INTO audit_events(ts, event, severity, vault_id, details, actor)
            VALUES(?, ?, ?, ?, ?, ?)
            """,
            (ts, event, severity, vault_id, details, actor),
        )

    def list_audit(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        event: str | None = None,
        severity: str | None = None,
    ) -> list[AuditEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if event:
            clauses.append("event = ?")
            params.append(event)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.extend([limit, offset])
        rows = self.fetchall(
            f"SELECT * FROM audit_events {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            params,
        )
        return [AuditEvent.from_row(row) for row in rows]

    def count_audit(self, *, event: str | None = None, severity: str | None = None) -> int:
        clauses: list[str] = []
        params: list[Any] = []
        if event:
            clauses.append("event = ?")
            params.append(event)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        row = self.fetchone(f"SELECT COUNT(*) AS c FROM audit_events {where}", params)
        return int(row["c"]) if row else 0

    def prune_audit(self, keep: int = 10000) -> None:
        self.execute(
            "DELETE FROM audit_events WHERE id NOT IN "
            "(SELECT id FROM audit_events ORDER BY id DESC LIMIT ?)",
            (keep,),
        )

    def distinct_audit_events(self) -> list[str]:
        rows = self.fetchall("SELECT DISTINCT event FROM audit_events ORDER BY event")
        return [row["event"] for row in rows]

    # ---------------------------------------------------------------- backups
    def upsert_backup(
        self,
        *,
        backup_id: str,
        filename: str,
        created_at: str,
        size: int,
        sha256: str,
        vault_ids: list[str],
        verified_at: str | None = None,
    ) -> None:
        self.execute(
            """
            INSERT INTO backups(id, filename, created_at, size, sha256, vault_ids, verified_at)
            VALUES(?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                filename=excluded.filename,
                created_at=excluded.created_at,
                size=excluded.size,
                sha256=excluded.sha256,
                vault_ids=excluded.vault_ids,
                verified_at=excluded.verified_at
            """,
            (
                backup_id,
                filename,
                created_at,
                size,
                sha256,
                json.dumps(vault_ids),
                verified_at,
            ),
        )

    def mark_backup_verified(self, backup_id: str, verified_at: str) -> None:
        self.execute(
            "UPDATE backups SET verified_at = ? WHERE id = ?", (verified_at, backup_id)
        )

    def get_backup(self, backup_id: str) -> BackupRecord | None:
        row = self.fetchone("SELECT * FROM backups WHERE id = ?", (backup_id,))
        return BackupRecord.from_row(row) if row else None

    def get_backup_by_filename(self, filename: str) -> BackupRecord | None:
        row = self.fetchone("SELECT * FROM backups WHERE filename = ?", (filename,))
        return BackupRecord.from_row(row) if row else None

    def list_backups(self) -> list[BackupRecord]:
        rows = self.fetchall("SELECT * FROM backups ORDER BY created_at DESC")
        return [BackupRecord.from_row(row) for row in rows]

    def delete_backup_record(self, backup_id: str) -> None:
        self.execute("DELETE FROM backups WHERE id = ?", (backup_id,))
