"""Jednorazowe kody OTP: generowanie, wysyłka, weryfikacja i limity.

Kod ma 8 cyfr i jest generowany przez `secrets`.  W bazie przechowywany jest
wyłącznie hash Argon2id — nigdy kod jawny.  Kod jest jednorazowy, wygasa po
5 minutach (konfigurowalne), a liczba prób i wysyłek jest ograniczona.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

try:  # argon2-cffi >= 23 używa InvalidHashError, starsze — InvalidHash.
    from argon2.exceptions import InvalidHashError
except ImportError:  # pragma: no cover - zależność od wersji biblioteki
    from argon2.exceptions import InvalidHash as InvalidHashError

from core.security import utc_now_iso

OTP_LENGTH = 8
OTP_MAX = 10**OTP_LENGTH


class OTPError(Exception):
    """Bazowy błąd OTP z komunikatem bezpiecznym dla użytkownika."""


class OTPConfigurationError(OTPError):
    pass


class OTPRateLimited(OTPError):
    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = max(0, int(retry_after))


@dataclass(slots=True)
class VerifyResult:
    ok: bool
    reason: str = ""
    attempts_remaining: int = 0


def generate_code() -> str:
    return f"{secrets.randbelow(OTP_MAX):0{OTP_LENGTH}d}"


class OTPManager:
    def __init__(
        self,
        db: Any,
        settings: Any,
        sender: Any,
        audit: Any | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self.sender = sender
        self.audit = audit
        self.clock = clock or time.time
        self.hasher = PasswordHasher(
            time_cost=settings.otp_hash_time_cost,
            memory_cost=settings.otp_hash_memory_cost,
            parallelism=settings.otp_hash_parallelism,
            hash_len=32,
            salt_len=16,
        )

    # ------------------------------------------------------------------ limits
    def _last_send(self, purpose: str) -> float | None:
        row = self.db.fetchone(
            "SELECT MAX(ts) AS ts FROM otp_sends WHERE purpose = ? AND success = 1",
            (purpose,),
        )
        return float(row["ts"]) if row and row["ts"] is not None else None

    def _sends_last_hour(self, purpose: str) -> int:
        since = self.clock() - 3600
        row = self.db.fetchone(
            "SELECT COUNT(*) AS c FROM otp_sends WHERE purpose = ? AND success = 1 AND ts >= ?",
            (purpose, since),
        )
        return int(row["c"]) if row else 0

    def seconds_until_resend(self, purpose: str = "login") -> int:
        last = self._last_send(purpose)
        if last is None:
            return 0
        return max(0, int(self.settings.otp_resend_cooldown - (self.clock() - last)))

    def _has_active_challenge(self, purpose: str) -> bool:
        row = self.db.fetchone(
            """
            SELECT 1 AS present FROM otp_challenges
            WHERE purpose = ? AND used = 0 AND invalidated = 0 AND expires_at > ?
            ORDER BY id DESC LIMIT 1
            """,
            (purpose, self.clock()),
        )
        return row is not None

    def _check_rate_limit(self, purpose: str) -> None:
        # Cooldown dotyczy ponownej wysyłki w trakcie aktywnego wyzwania.
        # Po udanym logowaniu lub unieważnieniu kodu nowa wysyłka jest dozwolona
        # (nadzór nad tempem zapewnia limit godzinowy).
        remaining = self.seconds_until_resend(purpose)
        if remaining > 0 and self._has_active_challenge(purpose):
            raise OTPRateLimited(
                f"Odczekaj {remaining} s przed ponownym wysłaniem kodu.", remaining
            )
        if self._sends_last_hour(purpose) >= self.settings.otp_max_per_hour:
            raise OTPRateLimited(
                "Przekroczono limit wysyłek kodów. Spróbuj ponownie później.",
                max(60, self.seconds_until_resend(purpose)),
            )

    # ------------------------------------------------------------------ request
    def request_code(self, purpose: str = "login", recipient: str | None = None) -> None:
        self._check_rate_limit(purpose)
        if self.sender is None:
            raise OTPConfigurationError("SMTP nie jest skonfigurowany.")
        configured = getattr(self.sender, "is_configured", True)
        if callable(configured):
            configured = configured()
        if not configured:
            raise OTPConfigurationError(
                "SMTP nie jest skonfigurowany. Uzupełnij dane serwera poczty."
            )

        now = self.clock()
        code = generate_code()
        code_hash = self.hasher.hash(code)
        expires = now + self.settings.otp_ttl_seconds

        # Nowy kod unieważnia wszystkie poprzednie.
        self.invalidate_all(purpose)
        send_row = self.db.execute(
            "INSERT INTO otp_sends(purpose, ts, success) VALUES(?, ?, 0)",
            (purpose, now),
        )
        challenge_id = self.db.execute(
            """
            INSERT INTO otp_challenges(purpose, code_hash, created_at, expires_at, attempts, max_attempts)
            VALUES(?, ?, ?, ?, 0, ?)
            """,
            (purpose, code_hash, now, expires, self.settings.otp_max_attempts),
        )

        target = recipient or self.settings.otp_recipient
        try:
            self.sender.send_otp(
                code, target, max(1, self.settings.otp_ttl_seconds // 60)
            )
        except Exception as exc:
            self.db.execute(
                "UPDATE otp_challenges SET invalidated = 1, used = 1, used_at = ? WHERE id = ?",
                (self.clock(), challenge_id),
            )
            if self.audit is not None:
                self.audit.record(
                    "auth.otp_failed",
                    severity="warning",
                    details={"reason": "smtp_delivery", "error_code": type(exc).__name__[:40]},
                )
            raise

        self.db.execute("UPDATE otp_sends SET success = 1 WHERE id = ?", (send_row,))
        if self.audit is not None:
            self.audit.record(
                "auth.otp_sent",
                details={"count": 1, "reason": purpose[:20]},
            )

    # ------------------------------------------------------------------- verify
    def verify_code(
        self,
        code: str,
        purpose: str = "login",
        now: float | None = None,
    ) -> VerifyResult:
        if not isinstance(code, str):
            return VerifyResult(False, "invalid_format", 0)
        normalized = "".join(ch for ch in code if ch.isdigit())
        if len(normalized) != OTP_LENGTH:
            return VerifyResult(False, "invalid_format", 0)

        current = self.clock() if now is None else now
        row = self.db.fetchone(
            """
            SELECT * FROM otp_challenges
            WHERE purpose = ? AND used = 0 AND invalidated = 0
            ORDER BY id DESC LIMIT 1
            """,
            (purpose,),
        )
        if row is None:
            return VerifyResult(False, "no_challenge", 0)

        challenge_id = int(row["id"])
        attempts = int(row["attempts"])
        max_attempts = int(row["max_attempts"])
        if current >= float(row["expires_at"]):
            self._mark_used(challenge_id, current, invalidated=True)
            return VerifyResult(False, "expired", 0)
        if attempts >= max_attempts:
            self._mark_used(challenge_id, current, invalidated=True)
            return VerifyResult(False, "too_many_attempts", 0)

        new_attempts = attempts + 1
        self.db.execute(
            "UPDATE otp_challenges SET attempts = ? WHERE id = ?",
            (new_attempts, challenge_id),
        )
        remaining = max(0, max_attempts - new_attempts)
        try:
            valid = self.hasher.verify(str(row["code_hash"]), normalized)
        except (VerificationError, InvalidHashError):
            valid = False
        except Exception:
            valid = False

        if not valid:
            if remaining <= 0:
                self._mark_used(challenge_id, current, invalidated=True)
            if self.audit is not None:
                self.audit.record(
                    "auth.otp_failed",
                    severity="warning",
                    details={"reason": "invalid", "remaining": remaining},
                )
            reason = "too_many_attempts" if remaining <= 0 else "invalid"
            return VerifyResult(False, reason, remaining)

        # Sukces: kod jednorazowy.
        self._mark_used(challenge_id, current, invalidated=False)
        self.invalidate_all(purpose, except_id=challenge_id)
        if self.audit is not None:
            self.audit.record("auth.otp_verified", details={"count": 1})
        return VerifyResult(True, "ok", 0)

    def _mark_used(self, challenge_id: int, now: float, *, invalidated: bool) -> None:
        self.db.execute(
            "UPDATE otp_challenges SET used = 1, used_at = ?, invalidated = ? WHERE id = ?",
            (now, 1 if invalidated else 0, challenge_id),
        )

    def invalidate_all(self, purpose: str = "login", except_id: int | None = None) -> None:
        if except_id is None:
            self.db.execute(
                "UPDATE otp_challenges SET invalidated = 1 WHERE purpose = ? AND invalidated = 0",
                (purpose,),
            )
        else:
            self.db.execute(
                "UPDATE otp_challenges SET invalidated = 1 WHERE purpose = ? AND id != ? AND invalidated = 0",
                (purpose, except_id),
            )

    def cleanup(self) -> None:
        cutoff = self.clock() - max(3600, self.settings.otp_ttl_seconds * 4)
        self.db.execute("DELETE FROM otp_challenges WHERE created_at < ?", (cutoff,))
        self.db.execute("DELETE FROM otp_sends WHERE ts < ?", (cutoff,))

    def active_seconds_remaining(self, purpose: str = "login") -> int:
        row = self.db.fetchone(
            """
            SELECT expires_at FROM otp_challenges
            WHERE purpose = ? AND used = 0 AND invalidated = 0
            ORDER BY id DESC LIMIT 1
            """,
            (purpose,),
        )
        if not row:
            return 0
        return max(0, int(float(row["expires_at"]) - self.clock()))

    def last_challenge_created(self, purpose: str = "login") -> float | None:
        row = self.db.fetchone(
            "SELECT MAX(created_at) AS ts FROM otp_challenges WHERE purpose = ?",
            (purpose,),
        )
        return float(row["ts"]) if row and row["ts"] is not None else None
