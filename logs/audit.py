"""Lokalny rejestr zdarzeń bezpieczeństwa.

Zasady:
* nigdy nie zapisujemy haseł, kodów OTP, kluczy, tokenów, danych SMTP,
  nazw plików/folderów ani treści plików;
* szczegóły są ograniczone do jawnej listy pól i typów prostych;
* dziennik nie opuszcza urządzenia.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from database.database import Database
from core.security import utc_now_iso

logger = logging.getLogger("loockdoor.audit")

EVENT_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,63}$")
SENSITIVE_KEYWORDS = {
    "password",
    "passwd",
    "haslo",
    "hasło",
    "passphrase",
    "otp",
    "code",
    "kod",
    "key",
    "klucz",
    "token",
    "secret",
    "smtp",
    "content",
    "tresc",
    "treść",
    "filename",
    "name",
    "path",
    "email",
}
ALLOWED_DETAILS = {
    "count",
    "node_type",
    "size",
    "bytes",
    "files",
    "folders",
    "vaults",
    "result",
    "reason",
    "source",
    "mode",
    "duration_ms",
    "backup_id",
    "verified",
    "restored",
    "attempts",
    "remaining",
    "error_code",
    "format",
}

LABELS: dict[str, str] = {
    "app.started": "Uruchomienie aplikacji",
    "app.setup_completed": "Zakończono konfigurację",
    "auth.password_failed": "Nieudane logowanie hasłem",
    "auth.lockout": "Blokada po nieudanych próbach",
    "auth.otp_sent": "Wysłano kod OTP",
    "auth.otp_failed": "Nieudana weryfikacja OTP",
    "auth.otp_verified": "Zweryfikowano kod OTP",
    "auth.otp_resent": "Ponowne wysłanie kodu OTP",
    "auth.login": "Poprawne uwierzytelnienie",
    "auth.logout": "Wylogowanie",
    "auth.locked": "Ręczna blokada",
    "auth.auto_locked": "Automatyczna blokada",
    "auth.session_expired": "Wygasła sesja",
    "auth.reauthenticated": "Ponowne uwierzytelnienie",
    "vault.created": "Utworzono sejf",
    "vault.unlocked": "Odblokowano sejf",
    "vault.locked": "Zablokowano sejf",
    "vault.unlock_failed": "Nieudane odblokowanie sejfu",
    "folder.created": "Utworzono folder",
    "file.imported": "Zaimportowano plik",
    "folder.imported": "Zaimportowano folder",
    "node.renamed": "Zmieniono nazwę",
    "node.moved": "Przeniesiono element",
    "node.trashed": "Przeniesiono do kosza",
    "node.restored": "Przywrócono z kosza",
    "node.purged": "Trwale usunięto element",
    "file.exported": "Wyeksportowano plik",
    "folder.exported": "Wyeksportowano folder",
    "backup.created": "Utworzono kopię zapasową",
    "backup.verified": "Zweryfikowano kopię zapasową",
    "backup.failed": "Błąd kopii zapasowej",
    "backup.restored": "Przywrócono z kopii zapasowej",
    "backup.deleted": "Usunięto plik kopii zapasowej",
    "settings.updated": "Zmieniono ustawienia",
    "settings.smtp_updated": "Zmieniono konfigurację SMTP",
    "settings.smtp_tested": "Test połączenia SMTP",
    "password.changed": "Zmieniono hasło główne",
    "security.integrity_check": "Kontrola integralności",
}

SEVERITY_LABELS = {
    "info": "Informacja",
    "warning": "Ostrzeżenie",
    "critical": "Krytyczne",
}

ICON_FOR_EVENT = {
    "auth": "shield",
    "vault": "vault",
    "file": "file",
    "folder": "folder",
    "node": "file",
    "backup": "backup",
    "settings": "settings",
    "password": "key",
    "security": "shield",
    "app": "spark",
}


def label_for(event: str) -> str:
    return LABELS.get(event, event.replace(".", " · "))


def severity_label(severity: str) -> str:
    return SEVERITY_LABELS.get(severity, severity)


def icon_for(event: str) -> str:
    prefix = event.split(".", 1)[0]
    return ICON_FOR_EVENT.get(prefix, "dot")


class AuditLog:
    def __init__(self, db: Database) -> None:
        self.db = db

    def _sanitize(self, details: dict[str, Any] | None, vault_id: str | None) -> tuple[str | None, str | None]:
        safe_vault: str | None = None
        if vault_id:
            if re.fullmatch(r"[a-f0-9]{32}", str(vault_id)):
                safe_vault = str(vault_id)
            else:
                safe_vault = None
        if not details:
            return None, safe_vault
        clean: dict[str, Any] = {}
        for key, value in details.items():
            key_text = str(key)[:40]
            if key_text not in ALLOWED_DETAILS:
                continue
            if any(word in key_text.lower() for word in SENSITIVE_KEYWORDS):
                continue
            if value is None:
                continue
            if isinstance(value, bool):
                clean[key_text] = value
            elif isinstance(value, int):
                clean[key_text] = value
            elif isinstance(value, float):
                clean[key_text] = round(value, 3)
            elif isinstance(value, str):
                text = value.replace("\n", " ").replace("\r", " ").strip()
                if "/" in text or "\\" in text:
                    continue
                if any(word in text.lower() for word in SENSITIVE_KEYWORDS):
                    continue
                clean[key_text] = text[:80]
            else:
                continue
        return (json.dumps(clean, ensure_ascii=False, sort_keys=True) if clean else None), safe_vault

    def record(
        self,
        event: str,
        *,
        severity: str = "info",
        vault_id: str | None = None,
        details: dict[str, Any] | None = None,
        actor: str = "local",
    ) -> None:
        if not EVENT_RE.fullmatch(event):
            logger.error("Odrzucono nieprawidłową nazwę zdarzenia audytu.")
            return
        if severity not in {"info", "warning", "critical"}:
            severity = "info"
        details_json, safe_vault = self._sanitize(details, vault_id)
        try:
            self.db.insert_audit(
                ts=utc_now_iso(),
                event=event,
                severity=severity,
                vault_id=safe_vault,
                details=details_json,
                actor="local" if actor != "local" else actor,
            )
            # Ograniczamy rozmiar dziennika, ale zostawiamy historię.
            count = self.db.count_audit()
            if count > 10000:
                self.db.prune_audit(10000)
        except Exception:
            logger.exception("Nie udało się zapisać zdarzenia audytu.")
        # Log konsolowy nie zawiera szczegółów wrażliwych.
        logger.info("audit event=%s severity=%s", event, severity)

    def recent(self, limit: int = 20) -> list[Any]:
        return self.db.list_audit(limit=limit)

    def search(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        event: str | None = None,
        severity: str | None = None,
    ) -> list[Any]:
        return self.db.list_audit(
            limit=limit, offset=offset, event=event, severity=severity
        )

    def count(self, *, event: str | None = None, severity: str | None = None) -> int:
        return self.db.count_audit(event=event, severity=severity)

    def event_types(self) -> list[str]:
        return self.db.distinct_audit_events()
