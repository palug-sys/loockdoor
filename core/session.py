"""Sesyjne przechowywanie kluczy w pamięci serwera.

Ciasteczko przeglądarki zawiera wyłącznie losowy identyfikator sesji.  Klucze
(keyring i klucze odblokowanych sejfów) nigdy nie trafiają do ciasteczka ani na
dysk.  Po automatycznej lub ręcznej blokadzie bufory kluczy są zerowane, a
sesja wymaga ponownego uwierzytelnienia.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from core.encryption import wipe


@dataclass
class Session:
    token: str
    csrf: str
    created_at: float
    last_seen: float
    authenticated: bool = False
    master_key: bytearray | None = None
    unlocked: dict[str, bytearray] = field(default_factory=dict)
    pending_master_key: bytearray | None = None
    pending_until: float = 0.0
    pending_purpose: str = ""
    setup_stage: str = ""
    setup_master_key: bytearray | None = None
    last_otp_at: float = 0.0
    auth_at: float = 0.0
    lock_reason: str = ""
    active_requests: int = 0

    def wipe_secrets(self) -> None:
        wipe(self.master_key)
        wipe(self.pending_master_key)
        wipe(self.setup_master_key)
        for key in self.unlocked.values():
            wipe(key)
        self.unlocked.clear()
        self.master_key = None
        self.pending_master_key = None
        self.setup_master_key = None


class SessionStore:
    def __init__(
        self,
        settings: Any,
        audit: Any | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.settings = settings
        self.audit = audit
        self.clock = clock or time.time
        self._sessions: dict[str, Session] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ basics
    def create(self) -> Session:
        now = self.clock()
        session = Session(
            token=secrets.token_urlsafe(32),
            csrf=secrets.token_urlsafe(32),
            created_at=now,
            last_seen=now,
        )
        with self._lock:
            self._sessions[session.token] = session
        return session

    def get(self, token: str | None, *, touch: bool = True) -> Session | None:
        if not token:
            return None
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return None
            if touch:
                session.last_seen = self.clock()
            return session

    def rotate(self, session: Session) -> Session:
        """Zmiana identyfikatora sesji po pełnym uwierzytelnieniu (anti-fixation)."""
        with self._lock:
            self._sessions.pop(session.token, None)
            session.token = secrets.token_urlsafe(32)
            session.csrf = secrets.token_urlsafe(32)
            session.last_seen = self.clock()
            self._sessions[session.token] = session
        return session

    def destroy(self, session: Session) -> None:
        with self._lock:
            self._sessions.pop(session.token, None)
            session.wipe_secrets()
            session.authenticated = False

    # ------------------------------------------------------------------- idle
    def begin_request(self, session: Session | None) -> None:
        if session is None:
            return
        with self._lock:
            session.active_requests += 1

    def end_request(self, session: Session | None) -> None:
        if session is None:
            return
        with self._lock:
            session.active_requests = max(0, session.active_requests - 1)

    def should_auto_lock(self, session: Session | None) -> bool:
        if session is None or not session.authenticated:
            return False
        with self._lock:
            if session.active_requests > 0:
                return False
            return (self.clock() - session.last_seen) >= self.settings.auto_lock_seconds

    def absolute_expired(self, session: Session | None) -> bool:
        if session is None or not session.authenticated:
            return False
        return (self.clock() - session.auth_at) >= self.settings.session_absolute_seconds

    def pending_valid(self, session: Session | None) -> bool:
        if session is None or session.pending_master_key is None:
            return False
        return self.clock() < session.pending_until

    def pending_expired(self, session: Session | None) -> bool:
        return (
            session is not None
            and session.pending_master_key is not None
            and self.clock() >= session.pending_until
        )

    # ------------------------------------------------------------------- state
    def lock(self, session: Session, reason: str) -> None:
        with self._lock:
            if session.master_key is None and not session.authenticated:
                return
            session.wipe_secrets()
            session.authenticated = False
            session.auth_at = 0.0
            session.lock_reason = reason
            session.last_seen = self.clock()
            if reason == "manual":
                session.last_otp_at = 0.0
            if self.audit is not None:
                event = "auth.auto_locked" if reason == "idle" else "auth.locked"
                self.audit.record(event, details={"reason": reason[:20]})

    def mark_authenticated(self, session: Session, master_key: bytes | bytearray) -> None:
        # Kopia musi powstać przed czyszczeniem: parametr może wskazywać na
        # pending_master_key lub setup_master_key tej samej sesji.
        master_copy = bytearray(master_key)
        with self._lock:
            wipe(session.master_key)
            wipe(session.pending_master_key)
            wipe(session.setup_master_key)
            session.master_key = master_copy
            session.pending_master_key = None
            session.setup_master_key = None
            session.authenticated = True
            session.setup_stage = ""
            session.auth_at = self.clock()
            session.last_seen = self.clock()
            session.lock_reason = ""
            session.last_otp_at = self.clock()
            self.rotate(session)

    def set_pending(
        self, session: Session, master_key: bytes | bytearray, purpose: str, ttl: int = 300
    ) -> None:
        key_copy = bytearray(master_key)
        with self._lock:
            wipe(session.pending_master_key)
            session.pending_master_key = key_copy
            session.pending_until = self.clock() + ttl
            session.pending_purpose = purpose

    def clear_pending(self, session: Session) -> None:
        with self._lock:
            wipe(session.pending_master_key)
            session.pending_master_key = None
            session.pending_until = 0.0
            session.pending_purpose = ""

    def start_setup(self, session: Session, master_key: bytes | bytearray) -> None:
        key_copy = bytearray(master_key)
        with self._lock:
            wipe(session.setup_master_key)
            session.setup_master_key = key_copy
            session.setup_stage = "smtp"

    def setup_active(self, session: Session | None) -> bool:
        return session is not None and session.setup_master_key is not None

    def finish_setup(self, session: Session) -> None:
        with self._lock:
            key = session.setup_master_key
            session.setup_master_key = None
            session.setup_stage = ""
            if key is not None:
                self.mark_authenticated(session, key)
                wipe(key)

    def can_skip_otp(self, session: Session | None) -> bool:
        if session is None or not session.last_otp_at:
            return False
        grace = self.settings.reauth_otp_grace_seconds
        return grace > 0 and (self.clock() - session.last_otp_at) <= grace

    # ------------------------------------------------------------- vault keys
    def store_vault_key(self, session: Session, vault_id: str, key: bytes | bytearray) -> None:
        key_copy = bytearray(key)
        with self._lock:
            wipe(session.unlocked.get(vault_id))
            session.unlocked[vault_id] = key_copy

    def get_vault_key(self, session: Session, vault_id: str) -> bytearray | None:
        # Zwracana jest referencja do bufora sesji. Wywołujący nie może jej
        # zerować; do własnych operacji powinien skopiować klucz.
        with self._lock:
            return session.unlocked.get(vault_id)

    def lock_vault(self, session: Session, vault_id: str) -> None:
        with self._lock:
            wipe(session.unlocked.pop(vault_id, None))

    def unlocked_ids(self, session: Session | None) -> set[str]:
        if session is None:
            return set()
        with self._lock:
            return set(session.unlocked)

    # ---------------------------------------------------------------- cleanup
    def cleanup(self) -> int:
        removed = 0
        now = self.clock()
        with self._lock:
            stale = []
            for token, session in self._sessions.items():
                if session.active_requests > 0:
                    continue
                max_idle = max(
                    self.settings.session_absolute_seconds,
                    self.settings.auto_lock_seconds * 4,
                )
                if now - session.last_seen > max_idle:
                    stale.append(token)
                    continue
                if session.pending_master_key is not None and now >= session.pending_until:
                    wipe(session.pending_master_key)
                    session.pending_master_key = None
                    session.pending_until = 0.0
                    session.pending_purpose = ""
            for token in stale:
                session = self._sessions.pop(token)
                session.wipe_secrets()
                removed += 1
        return removed

    def count(self) -> int:
        with self._lock:
            return len(self._sessions)
