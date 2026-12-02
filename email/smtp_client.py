"""Klient SMTP do wysyłania jednorazowych kodów.

Dane SMTP pochodzą wyłącznie z konfiguracji (zmienne środowiskowe / smtp.env).
Hasło nie jest logowane ani zwracane w komunikatach błędów.
"""

from __future__ import annotations

import logging
import smtplib
import ssl
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

from email import templates

logger = logging.getLogger("loockdoor.smtp")


class SMTPDeliveryError(Exception):
    """Błąd wysyłki z bezpiecznym komunikatem dla użytkownika."""


@dataclass(frozen=True)
class SMTPConfig:
    host: str
    port: int
    security: str
    user: str = ""
    password: str = field(default="", repr=False)
    from_address: str = ""
    timeout: int = 30

    @property
    def effective_from(self) -> str:
        return self.from_address or self.user

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.host:
            errors.append("Brak adresu serwera SMTP.")
        if not (1 <= int(self.port) <= 65535):
            errors.append("Nieprawidłowy port SMTP.")
        if self.security not in {"ssl", "starttls", "none"}:
            errors.append("Nieprawidłowy tryb zabezpieczenia SMTP.")
        if not self.effective_from:
            errors.append("Brak adresu nadawcy SMTP.")
        elif "@" not in self.effective_from or len(self.effective_from) > 320:
            errors.append("Nieprawidłowy adres nadawcy SMTP.")
        if self.user and not self.password:
            errors.append("Podaj hasło SMTP dla wybranego użytkownika.")
        if self.security == "none" and self.host not in {"127.0.0.1", "localhost", "::1"}:
            errors.append(
                "Połączenie bez TLS jest dozwolone tylko z lokalnym serwerem SMTP."
            )
        return errors


def config_from_settings(settings: Any) -> SMTPConfig:
    return SMTPConfig(
        host=settings.smtp_host,
        port=settings.smtp_port,
        security=settings.smtp_security,
        user=settings.smtp_user,
        password=settings.smtp_password,
        from_address=settings.smtp_from,
        timeout=settings.smtp_timeout,
    )


class OTPEmailSender:
    def __init__(self, config: SMTPConfig) -> None:
        self.config = config

    @property
    def is_configured(self) -> bool:
        return not self.config.validate()

    def _connect(self) -> smtplib.SMTP:
        config = self.config
        context = ssl.create_default_context()
        if config.security == "ssl":
            smtp = smtplib.SMTP_SSL(
                config.host, config.port, timeout=config.timeout, context=context
            )
        else:
            smtp = smtplib.SMTP(config.host, config.port, timeout=config.timeout)
            smtp.ehlo()
            if config.security == "starttls":
                smtp.starttls(context=context)
                smtp.ehlo()
        if config.user:
            smtp.login(config.user, config.password)
        return smtp

    def test_connection(self) -> tuple[bool, str]:
        errors = self.config.validate()
        if errors:
            return False, errors[0]
        smtp: smtplib.SMTP | None = None
        try:
            smtp = self._connect()
            code, _ = smtp.noop()
            return (code == 250, "Połączenie SMTP działa poprawnie." if code == 250 else "Serwer SMTP nie odpowiedział poprawnie.")
        except smtplib.SMTPAuthenticationError:
            return False, "Serwer SMTP odrzucił dane logowania."
        except smtplib.SMTPNotSupportedError:
            return False, "Serwer SMTP nie obsługuje wymaganego trybu TLS."
        except (ssl.SSLError, OSError, smtplib.SMTPException):
            logger.warning("Test połączenia SMTP nie powiódł się (%s).", "network")
            return False, "Nie można połączyć się z serwerem SMTP. Sprawdź host, port i TLS."
        finally:
            if smtp is not None:
                try:
                    smtp.quit()
                except Exception:
                    try:
                        smtp.close()
                    except Exception:
                        pass

    def send_otp(self, code: str, recipient: str, ttl_minutes: int) -> None:
        errors = self.config.validate()
        if errors:
            raise SMTPDeliveryError(errors[0])
        if not recipient or "@" not in recipient:
            raise SMTPDeliveryError("Nieprawidłowy adres odbiorcy kodu.")

        message = EmailMessage()
        message["Subject"] = templates.SUBJECT
        message["From"] = self.config.effective_from
        message["To"] = recipient
        message.set_content(templates.render_text(code, ttl_minutes))
        message.add_alternative(templates.render_html(code, ttl_minutes), subtype="html")

        smtp: smtplib.SMTP | None = None
        try:
            smtp = self._connect()
            refused = smtp.send_message(message)
            if refused:
                raise SMTPDeliveryError("Serwer SMTP odrzucił adres odbiorcy.")
            logger.info("Kod OTP został przekazany do serwera SMTP.")
        except SMTPDeliveryError:
            raise
        except smtplib.SMTPAuthenticationError as exc:
            logger.warning("SMTP authentication failed.")
            raise SMTPDeliveryError(
                "Serwer SMTP odrzucił dane logowania. Sprawdź konfigurację."
            ) from exc
        except smtplib.SMTPRecipientsRefused as exc:
            logger.warning("SMTP recipient refused.")
            raise SMTPDeliveryError("Serwer SMTP odrzucił adres odbiorcy.") from exc
        except (ssl.SSLError, smtplib.SMTPNotSupportedError) as exc:
            logger.warning("SMTP TLS failure.")
            raise SMTPDeliveryError(
                "Nie udało się ustanowić bezpiecznego połączenia SMTP."
            ) from exc
        except (OSError, smtplib.SMTPException) as exc:
            logger.warning("SMTP delivery failure (%s).", type(exc).__name__)
            raise SMTPDeliveryError(
                "Nie można wysłać wiadomości przez SMTP. Spróbuj ponownie później."
            ) from exc
        finally:
            if smtp is not None:
                try:
                    smtp.quit()
                except Exception:
                    try:
                        smtp.close()
                    except Exception:
                        pass


def create_sender(settings: Any) -> OTPEmailSender:
    return OTPEmailSender(config_from_settings(settings))
