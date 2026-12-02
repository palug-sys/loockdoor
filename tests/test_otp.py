"""Testy kodów jednorazowych: format, ważność, limity."""

from __future__ import annotations

import pytest

from core.otp import OTPManager, OTPRateLimited, generate_code
from database.database import Database
from tests.conftest import FakeSender


@pytest.fixture
def otp_env(settings):
    settings.otp_resend_cooldown = 30
    settings.otp_max_per_hour = 5
    settings.otp_ttl_seconds = 300
    settings.otp_max_attempts = 3
    db = Database(settings.db_path)
    db.initialize()
    now = [1_000_000.0]
    sender = FakeSender(settings)
    manager = OTPManager(db, settings, sender, clock=lambda: now[0])
    return manager, sender, now


def test_generated_code_has_eight_digits():
    for _ in range(200):
        code = generate_code()
        assert len(code) == 8
        assert code.isdigit()


def test_request_and_verify_once(otp_env):
    manager, sender, now = otp_env
    manager.request_code("login")
    assert len(sender.codes) == 1
    code = sender.codes[-1]
    result = manager.verify_code(code, "login")
    assert result.ok
    second = manager.verify_code(code, "login")
    assert not second.ok
    assert second.reason == "no_challenge"


def test_expired_code_is_rejected(otp_env):
    manager, sender, now = otp_env
    manager.request_code("login")
    result = manager.verify_code(sender.codes[-1], "login", now=now[0] + 301)
    assert not result.ok
    assert result.reason == "expired"
    again = manager.verify_code(sender.codes[-1], "login")
    assert not again.ok


def test_attempt_limit_invalidates_code(otp_env):
    manager, sender, now = otp_env
    manager.request_code("login")
    code = sender.codes[-1]
    for _ in range(2):
        result = manager.verify_code("00000000" if code != "00000000" else "11111111", "login")
        assert not result.ok
        assert result.reason == "invalid"
    final = manager.verify_code("22222222" if code != "22222222" else "33333333", "login")
    assert not final.ok
    assert final.reason == "too_many_attempts"
    assert not manager.verify_code(code, "login").ok


def test_invalid_format_does_not_consume_attempt(otp_env):
    manager, sender, now = otp_env
    manager.request_code("login")
    result = manager.verify_code("123", "login")
    assert result.reason == "invalid_format"
    assert manager.verify_code(sender.codes[-1], "login").ok


def test_resend_cooldown(otp_env):
    manager, sender, now = otp_env
    manager.request_code("login")
    assert manager.seconds_until_resend("login") > 0
    with pytest.raises(OTPRateLimited):
        manager.request_code("login")
    now[0] += settings_cooldown(manager) + 1
    manager.request_code("login")
    assert len(sender.codes) == 2


def settings_cooldown(manager):
    return manager.settings.otp_resend_cooldown


def test_new_code_invalidates_previous(otp_env):
    manager, sender, now = otp_env
    manager.request_code("login")
    first = sender.codes[-1]
    now[0] += manager.settings.otp_resend_cooldown + 1
    manager.request_code("login")
    second = sender.codes[-1]
    assert first != second
    assert not manager.verify_code(first, "login").ok
    assert manager.verify_code(second, "login").ok


def test_hourly_send_limit(otp_env):
    manager, sender, now = otp_env
    for _ in range(manager.settings.otp_max_per_hour):
        manager.request_code("login")
        now[0] += manager.settings.otp_resend_cooldown + 1
    with pytest.raises(OTPRateLimited):
        manager.request_code("login")


def test_delivery_failure_invalidates_challenge(otp_env):
    manager, sender, now = otp_env
    sender.fail = RuntimeError("boom")
    with pytest.raises(RuntimeError):
        manager.request_code("login")
    sender.fail = None
    result = manager.verify_code("12345678", "login")
    assert not result.ok
    assert result.reason == "no_challenge"
