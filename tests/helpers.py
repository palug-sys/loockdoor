"""Pomocnicze operacje HTTP dla testów interfejsu."""

from __future__ import annotations

import io
import re

from tests.conftest import TEST_PASSWORD, TEST_SMTP_PASSWORD

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')


def csrf_from(response) -> str:
    match = CSRF_RE.search(response.get_data(as_text=True))
    assert match, "Brak tokenu CSRF w odpowiedzi"
    return match.group(1)


def perform_setup(client, app, password: str = TEST_PASSWORD):
    state = app.extensions["loockdoor"]
    page = client.get("/setup")
    assert page.status_code == 200
    response = client.post(
        "/setup",
        data={
            "csrf": csrf_from(page),
            "setup_token": state.setup_token,
            "password": password,
            "confirm": password,
            "host": "smtp.example.com",
            "port": "587",
            "security": "starttls",
            "user": "sender@example.com",
            "smtp_password": TEST_SMTP_PASSWORD,
            "from": "sender@example.com",
            "timeout": "30",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    fake = state.otp.sender
    assert fake.codes, "Kod konfiguracyjny nie został wygenerowany"
    page = client.get("/setup/verify")
    response = client.post(
        "/setup/verify",
        data={"csrf": csrf_from(page), "code": fake.codes[-1]},
        follow_redirects=False,
    )
    assert response.status_code == 302
    return state


def create_vault(client, name: str = "Dokumenty") -> str:
    page = client.get("/vaults")
    response = client.post(
        "/vaults/create",
        data={"csrf": csrf_from(page), "name": name},
        follow_redirects=False,
    )
    assert response.status_code == 302
    location = response.headers["Location"]
    return location.split("/vaults/")[1].split("?")[0]


def import_bytes(client, vault_id: str, name: str, data: bytes, parent_id: str = ""):
    page = client.get(f"/vaults/{vault_id}")
    return client.post(
        f"/vaults/{vault_id}/import",
        data={
            "csrf": csrf_from(page),
            "parent_id": parent_id,
            "next": f"/vaults/{vault_id}",
            "files": (io.BytesIO(data), name),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )


def login_with_otp(client, app, password: str = TEST_PASSWORD):
    state = app.extensions["loockdoor"]
    page = client.get("/login")
    response = client.post(
        "/login",
        data={"csrf": csrf_from(page), "password": password},
        follow_redirects=False,
    )
    assert response.status_code == 302
    fake = state.otp.sender
    page = client.get("/otp")
    response = client.post(
        "/otp",
        data={"csrf": csrf_from(page), "code": fake.codes[-1]},
        follow_redirects=False,
    )
    assert response.status_code == 302
    return response
