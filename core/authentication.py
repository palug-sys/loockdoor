"""Logika uwierzytelniania: hasło główne, limity prób i drugi składnik OTP.

Warstwa ta jest niezależna od Flask.  Kontrolery przekazują obiekt sesji z
`core.session`, dzięki czemu można ją testować bez serwera HTTP.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

from core.key_manager import (
    InvalidPasswordError,
    KeyManager,
    KeyManagerError,
)
from core.otp import OTPManager, OTPRateLimited, VerifyResult
from core.security import constant_time_eq, password_errors
from email.smtp_client import SMTPConfig, create_sender


class AuthError(Exception):
    """Bezpieczny komunikat błędu uwierzytelniania."""


class AuthLocked(AuthError):
    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = max(0, int(retry_after))


class SetupError(AuthError):
    pass


@dataclass(slots=True)
class LoginState:
    stage: str
    retry_after: int = 0


class AuthManager:
    def __init__(
        self,
        settings: Any,
        db: Any,
        key_manager: KeyManager,
        otp_manager: OTPManager,
        sessions: Any,
        vault_manager: Any,
        audit: Any | None = None,
        clock: Callable[[], float] | None = None,
        sender_factory: Callable[[Any], Any] | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.keys = key_manager
        self.otp = otp_manager
        self.sessions = sessions
        self.vaults = vault_manager
        self.audit = audit
        self.clock = clock or time.time
        self.sender_factory = sender_factory or create_sender

    # ------------------------------------------------------------------ setup
    def is_initialized(self) -> bool:
        return self.keys.is_initialized()

    def begin_setup(
        self,
        session: Any,
        *,
        password: str,
        confirm: str,
        smtp_values: dict[str, str],
    ) -> None:
        if self.is_initialized():
            raise SetupError("Aplikacja jest już skonfigurowana.")
        errors = password_errors(password)
        if confirm != password:
            errors.append("Hasła nie są identyczne.")
        if errors:
            raise SetupError(errors[0])

        smtp_config = SMTPConfig(
            host=str(smtp_values.get("host", "")).strip(),
            port=int(smtp_values.get("port") or 587),
            security=str(smtp_values.get("security", "starttls")),
            user=str(smtp_values.get("user", "")).strip(),
            password=str(smtp_values.get("password", "")),
            from_address=str(smtp_values.get("from", "")).strip(),
            timeout=int(smtp_values.get("timeout") or 30),
        )
        smtp_errors = smtp_config.validate()
        if smtp_errors:
            raise SetupError(smtp_errors[0])

        keyring: bytearray | None = None
        master_created = False
        try:
            keyring = self.keys.create_master(password, confirm)
            master_created = True
            self.settings.save_smtp(smtp_values)
            self.otp.sender = self.sender_factory(self.settings)
            self.otp.request_code("setup", self.settings.otp_recipient)
        except OTPRateLimited as exc:
            if master_created:
                self._rollback_master()
            if keyring is not None:
                from core.encryption import wipe

                wipe(keyring)
            raise AuthLocked(str(exc), exc.retry_after) from exc
        except Exception:
            if master_created:
                self._rollback_master()
            if keyring is not None:
                from core.encryption import wipe

                wipe(keyring)
            raise
        if keyring is None:
            raise SetupError("Nie udało się utworzyć klucza głównego.")
        self.sessions.start_setup(session, keyring)
        session.setup_stage = "otp"
        from core.encryption import wipe

        wipe(keyring)

    def _rollback_master(self) -> None:
        try:
            self.keys.path.unlink(missing_ok=True)
        except OSError:
            pass

    def verify_setup(self, session: Any, code: str) -> VerifyResult:
        if not self.sessions.setup_active(session):
            return VerifyResult(False, "no_setup", 0)
        result = self.otp.verify_code(code, "setup")
        if not result.ok:
            return result
        self.sessions.finish_setup(session)
        try:
            (self.settings.data_dir / "setup.token").unlink(missing_ok=True)
        except OSError:
            pass
        if self.audit is not None:
            self.audit.record("app.setup_completed")
            self.audit.record("auth.login")
        return result

    # ------------------------------------------------------------- password
    def lockout_remaining(self) -> int:
        since = self.clock() - self.settings.login_window_seconds
        row = self.db.fetchone(
            "SELECT COUNT(*) AS c, MAX(ts) AS last_ts FROM login_failures WHERE ts >= ?",
            (since,),
        )
        if not row:
            return 0
        count = int(row["c"] or 0)
        if count < self.settings.login_max_attempts:
            return 0
        last = float(row["last_ts"] or 0)
        remaining = last + self.settings.login_lockout_seconds - self.clock()
        return max(0, int(remaining))

    def _record_failure(self) -> int:
        now = self.clock()
        self.db.execute("INSERT INTO login_failures(ts) VALUES(?)", (now,))
        since = now - self.settings.login_window_seconds
        self.db.execute("DELETE FROM login_failures WHERE ts < ?", (since,))
        row = self.db.fetchone(
            "SELECT COUNT(*) AS c FROM login_failures WHERE ts >= ?", (since,)
        )
        count = int(row["c"] or 0) if row else 1
        if self.audit is not None:
            self.audit.record(
                "auth.password_failed",
                severity="warning",
                details={
                    "attempts": count,
                    "remaining": max(0, self.settings.login_max_attempts - count),
                },
            )
        if count >= self.settings.login_max_attempts and self.audit is not None:
            self.audit.record(
                "auth.lockout",
                severity="critical",
                details={"attempts": count},
            )
        return count

    def verify_master_password(self, password: str) -> bytearray:
        remaining = self.lockout_remaining()
        if remaining > 0:
            raise AuthLocked(
                f"Zbyt wiele nieudanych prób. Spróbuj ponownie za {remaining} s.",
                remaining,
            )
        try:
            keyring = self.keys.unlock(password)
        except (InvalidPasswordError, KeyManagerError):
            self._record_failure()
            raise AuthError("Nieprawidłowe hasło główne.") from None
        self.db.execute("DELETE FROM login_failures", ())
        return keyring

    # ------------------------------------------------------------------ login
    def login_with_password(self, session: Any, password: str) -> None:
        """Weryfikuje hasło i wysyła kod OTP (pierwszy składnik zaliczony)."""
        self.otp.invalidate_all("login")
        keyring = self.verify_master_password(password)
        try:
            self.sessions.set_pending(session, keyring, "login", ttl=300)
        finally:
            from core.encryption import wipe

            wipe(keyring)
        try:
            self.otp.request_code("login", self.settings.otp_recipient)
        except OTPRateLimited as exc:
            raise AuthLocked(str(exc), exc.retry_after) from exc

    def verify_login(self, session: Any, code: str) -> VerifyResult:
        if not self.sessions.pending_valid(session):
            return VerifyResult(False, "no_pending", 0)
        result = self.otp.verify_code(code, "login")
        if not result.ok:
            return result
        pending = session.pending_master_key
        if pending is None:
            return VerifyResult(False, "no_pending", 0)
        self.sessions.mark_authenticated(session, pending)
        if self.audit is not None:
            self.audit.record("auth.login")
        return result

    def resend_login_code(self, session: Any) -> None:
        if not self.sessions.pending_valid(session):
            raise AuthError("Sesja logowania wygasła. Wpisz hasło ponownie.")
        try:
            self.otp.request_code("login", self.settings.otp_recipient)
        except OTPRateLimited as exc:
            raise AuthLocked(str(exc), exc.retry_after) from exc
        if self.audit is not None:
            self.audit.record("auth.otp_resent")

    def unlock(self, session: Any, password: str) -> bool:
        """Ponowne uwierzytelnienie po blokadzie.

        Zwraca True, jeśli udało się od razu odblokować (hasło + ważny okres
        łaski OTP), albo False, jeśli wysłano nowy kod i trzeba przejść do /otp.
        """
        self.otp.invalidate_all("login")
        keyring = self.verify_master_password(password)
        try:
            if self.sessions.can_skip_otp(session):
                self.sessions.mark_authenticated(session, keyring)
                if self.audit is not None:
                    self.audit.record("auth.reauthenticated")
                return True
            self.sessions.set_pending(session, keyring, "login", ttl=300)
        finally:
            from core.encryption import wipe

            wipe(keyring)
        try:
            self.otp.request_code("login", self.settings.otp_recipient)
        except OTPRateLimited as exc:
            raise AuthLocked(str(exc), exc.retry_after) from exc
        return False

    def logout(self, session: Any) -> None:
        if self.audit is not None:
            self.audit.record("auth.logout")
        self.sessions.destroy(session)

    def lock(self, session: Any, reason: str = "manual") -> None:
        self.sessions.lock(session, reason)

    # -------------------------------------------------------------- password
    def change_password(
        self, session: Any, old_password: str, new_password: str, confirm: str
    ) -> None:
        if not session.authenticated:
            raise AuthError("Sesja wygasła. Zaloguj się ponownie.")
        if new_password != confirm:
            raise AuthError("Nowe hasła nie są identyczne.")
        errors = password_errors(new_password)
        if errors:
            raise AuthError(errors[0])
        try:
            keyring = self.keys.change_password(old_password, new_password, confirm)
        except KeyManagerError as exc:
            raise AuthError(str(exc)) from exc
        try:
            self.sessions.mark_authenticated(session, keyring)
        finally:
            from core.encryption import wipe

            wipe(keyring)
        if self.audit is not None:
            self.audit.record("password.changed")

    # ------------------------------------------------------------------ help
    def unlock_vault_key(self, session: Any, vault_id: str, password: str) -> bytearray:
        keyring = self.verify_master_password(password)
        try:
            if session.master_key is None or not constant_time_eq(
                bytes(keyring), bytes(session.master_key)
            ):
                raise AuthError("Hasło nie pasuje do bieżącej sesji.")
            from core.vault_manager import VaultCorrupt

            try:
                return self.vaults.unlock_key(vault_id, keyring)
            except VaultCorrupt as exc:
                raise AuthError(str(exc)) from exc
        finally:
            from core.encryption import wipe

            wipe(keyring)
