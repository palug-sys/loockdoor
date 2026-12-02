"""Wspólne fixtures testów loockdoor."""

from __future__ import annotations

import pytest

from config import Settings
from interface.app import create_app

TEST_PASSWORD = "bardzo-dlugie-haslo-123"
TEST_SMTP_PASSWORD = "tajne-haslo-smtp"

LOW_COST_OVERRIDES = {
    "kdf_time_cost": 1,
    "kdf_memory_cost": 8192,
    "kdf_parallelism": 1,
    "otp_hash_time_cost": 1,
    "otp_hash_memory_cost": 8192,
    "otp_hash_parallelism": 1,
    "chunk_size": 16 * 1024,
}


class FakeSender:
    """Rejestruje kody OTP zamiast wysyłać je przez SMTP."""

    def __init__(self, settings) -> None:
        self.settings = settings
        self.codes: list[str] = []
        self.recipients: list[str] = []
        self.fail: Exception | None = None

    @property
    def is_configured(self) -> bool:
        return True

    def send_otp(self, code: str, recipient: str, ttl_minutes: int) -> None:
        if self.fail is not None:
            raise self.fail
        self.codes.append(code)
        self.recipients.append(recipient)

    def test_connection(self) -> tuple[bool, str]:
        return True, "Połączenie SMTP działa poprawnie."


@pytest.fixture
def settings(tmp_path):
    overrides = dict(LOW_COST_OVERRIDES)
    s = Settings.load(data_dir=tmp_path / "instance", overrides=overrides)
    s.ensure_directories()
    return s


@pytest.fixture
def sender_box():
    created: list[FakeSender] = []

    def factory(settings):
        sender = FakeSender(settings)
        created.append(sender)
        return sender

    factory.created = created
    return factory


@pytest.fixture
def app(settings, sender_box):
    application = create_app(settings, sender_factory=sender_box)
    application.config.update(TESTING=True)
    application.extensions["test_senders"] = sender_box.created
    return application


@pytest.fixture
def client(app):
    return app.test_client()
