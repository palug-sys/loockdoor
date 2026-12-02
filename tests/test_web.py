"""Testy przepływu WWW, sesji, blokad i ochrony przed atakami."""

from __future__ import annotations

import dataclasses
import io
import re
import zipfile

import pytest

from config import Settings
from interface.app import create_app
from tests.conftest import TEST_PASSWORD, TEST_SMTP_PASSWORD
from tests.helpers import (
    create_vault,
    csrf_from,
    import_bytes,
    login_with_otp,
    perform_setup,
)


def test_health_and_security_headers(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in response.headers
    assert response.headers["Cache-Control"].startswith("no-store")


def test_setup_requires_correct_setup_token(client, app):
    state = app.extensions["loockdoor"]
    page = client.get("/setup")
    response = client.post(
        "/setup",
        data={
            "csrf": csrf_from(page),
            "setup_token": "zly-token",
            "password": TEST_PASSWORD,
            "confirm": TEST_PASSWORD,
            "host": "smtp.example.com",
            "port": "587",
            "security": "starttls",
            "user": "sender@example.com",
            "smtp_password": TEST_SMTP_PASSWORD,
            "from": "sender@example.com",
            "timeout": "30",
        },
    )
    assert response.status_code == 200
    assert not state.key_manager.is_initialized()
    assert state.setup_token


def test_full_setup_login_and_lock_flow(client, app):
    state = perform_setup(client, app)
    assert state.key_manager.is_initialized()
    assert not (state.settings.data_dir / "setup.token").exists()

    # Po konfiguracji /setup przekierowuje do logowania.
    assert client.get("/setup").status_code == 302

    page = client.get("/logout")  # GET nie jest dozwolony
    assert page.status_code == 405

    response = client.post("/logout", data={"csrf": csrf_from(client.get("/dashboard"))})
    assert response.status_code == 302
    assert client.get("/dashboard").status_code == 302

    login_with_otp(client, app)
    assert client.get("/dashboard").status_code == 200

    page = client.get("/dashboard")
    response = client.post("/lock", data={"csrf": csrf_from(page)})
    assert response.status_code == 302
    locked = client.get("/dashboard")
    assert locked.status_code == 302
    assert "/login" in locked.headers["Location"]

    # Ręczna blokada wymaga ponownego OTP, nawet w okresie łaski.
    page = client.get("/login")
    response = client.post(
        "/login", data={"csrf": csrf_from(page), "password": TEST_PASSWORD}
    )
    assert response.status_code == 302
    assert "/otp" in response.headers["Location"]
    page = client.get("/otp")
    response = client.post(
        "/otp", data={"csrf": csrf_from(page), "code": state.otp.sender.codes[-1]}
    )
    assert response.status_code == 302
    assert client.get("/dashboard").status_code == 200


def test_wrong_password_and_lockout(client, app):
    state = perform_setup(client, app)
    client.post("/logout", data={"csrf": csrf_from(client.get("/dashboard"))})
    page = client.get("/login")
    token = csrf_from(page)
    for _ in range(state.settings.login_max_attempts):
        response = client.post(
            "/login", data={"csrf": token, "password": "zupelnie-zle-haslo-000"}
        )
        assert response.status_code == 200
        token = csrf_from(response)
        assert "Nieprawidłowe hasło" in response.get_data(as_text=True)
    response = client.post("/login", data={"csrf": token, "password": TEST_PASSWORD})
    assert response.status_code == 200
    assert "Zbyt wiele" in response.get_data(as_text=True)


def test_otp_wrong_code_and_one_time_use(client, app):
    state = perform_setup(client, app)
    client.post("/logout", data={"csrf": csrf_from(client.get("/dashboard"))})
    page = client.get("/login")
    client.post("/login", data={"csrf": csrf_from(page), "password": TEST_PASSWORD})
    page = client.get("/otp")
    token = csrf_from(page)
    wrong = "00000000" if state.otp.sender.codes[-1] != "00000000" else "11111111"
    response = client.post("/otp", data={"csrf": token, "code": wrong})
    assert response.status_code == 200
    assert "Nieprawidłowy kod" in response.get_data(as_text=True)
    code = state.otp.sender.codes[-1]
    response = client.post("/otp", data={"csrf": token, "code": code})
    assert response.status_code == 302
    # Ponowne użycie tego samego kodu nie może zalogować.
    client.post("/logout", data={"csrf": csrf_from(client.get("/dashboard"))})
    page = client.get("/login")
    client.post("/login", data={"csrf": csrf_from(page), "password": TEST_PASSWORD})
    page = client.get("/otp")
    response = client.post(
        "/otp", data={"csrf": csrf_from(page), "code": code}
    )
    assert response.status_code == 200
    assert client.get("/dashboard").status_code == 302


def test_csrf_is_required(client, app):
    perform_setup(client, app)
    response = client.post("/vaults/create", data={"name": "Bez tokenu"})
    assert response.status_code == 400
    response = client.post(
        "/vaults/create", data={"csrf": "zly", "name": "Bez tokenu"}
    )
    assert response.status_code == 400
    assert client.get("/vaults").status_code == 200
    assert "Bez tokenu" not in client.get("/vaults").get_data(as_text=True)


def test_idle_auto_lock_wipes_session(client, app):
    state = perform_setup(client, app)
    vault_id = create_vault(client, "Auto blokada")
    assert client.get(f"/vaults/{vault_id}").status_code == 200
    session = next(
        item for item in state.sessions._sessions.values() if item.authenticated
    )
    session.last_seen -= state.settings.auto_lock_seconds + 5
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert "locked=1" in response.headers["Location"]
    assert session.master_key is None
    assert session.unlocked == {}
    assert not session.authenticated


def test_vault_import_export_and_integrity(client, app):
    perform_setup(client, app)
    vault_id = create_vault(client, "Pliki")
    response = import_bytes(client, vault_id, "raport.txt", b"tresc raportu")
    assert response.status_code == 302
    page = client.get(f"/vaults/{vault_id}")
    html = page.get_data(as_text=True)
    assert "raport.txt" in html
    match = re.search(r'/vaults/[a-f0-9]+/nodes/[a-f0-9]+/download', html)
    assert match
    download = client.get(match.group(0))
    assert download.status_code == 200
    assert download.data == b"tresc raportu"
    assert "attachment" in download.headers["Content-Disposition"]

    # Uszkodzenie zaszyfrowanego bloba blokuje eksport i jest raportowane.
    state = app.extensions["loockdoor"]
    blob = next((state.settings.vaults_dir / vault_id / "blobs").glob("*.enc"))
    raw = bytearray(blob.read_bytes())
    raw[-10] ^= 0x01
    blob.write_bytes(bytes(raw))
    broken = client.get(match.group(0))
    assert broken.status_code == 302
    assert "err=" in broken.headers["Location"]
    assert b"tresc raportu" not in broken.data
    page = client.get(f"/vaults/{vault_id}")
    token = csrf_from(page)
    result = client.post(
        f"/vaults/{vault_id}/integrity", data={"csrf": token}, follow_redirects=False
    )
    assert result.status_code == 302
    assert "ok=integrity_fail" in result.headers["Location"]


def test_path_traversal_and_invalid_ids_are_rejected(client, app):
    perform_setup(client, app)
    vault_id = create_vault(client, "Bezpieczenstwo")
    for target in (
        "/vaults/../../etc/passwd",
        "/vaults/0" * 32,
        "/vaults/" + "A" * 32,
        f"/vaults/{vault_id}/nodes/../../x/download",
        f"/vaults/{vault_id}/nodes/" + "b" * 31 + "/download",
    ):
        response = client.get(target)
        assert response.status_code in (302, 400, 404)
        assert b"root:" not in response.data
    # Import z próbą wyjścia poza katalog jest odrzucany, a nazwa nie trafia do UI.
    response = import_bytes(client, vault_id, "../../etc/passwd", b"x")
    assert response.status_code == 302
    html = client.get(f"/vaults/{vault_id}").get_data(as_text=True)
    assert "passwd" not in html
    assert "../" not in html


def test_names_never_reach_disk_or_audit(client, app):
    state = perform_setup(client, app)
    vault_id = create_vault(client, "TajnySejf")
    secret_content = b"unikalna-tresc-ktorej-nie-wolno-loggowac"
    import_bytes(client, vault_id, "tajny-plik.txt", secret_content)

    rows = state.db.list_audit(limit=500)
    serialized = " ".join(str(dataclasses.asdict(row)) for row in rows)
    for forbidden in (
        TEST_PASSWORD,
        TEST_SMTP_PASSWORD,
        *(state.otp.sender.codes or ["\0"]),
        "TajnySejf",
        "tajny-plik.txt",
        "unikalna-tresc",
    ):
        assert forbidden not in serialized

    data_bytes = b""
    for path in state.settings.data_dir.rglob("*"):
        if path.is_file() and path.name not in {"secret.key", "setup.token"}:
            data_bytes += path.read_bytes()
    assert b"TajnySejf" not in data_bytes
    assert b"tajny-plik.txt" not in data_bytes
    assert secret_content not in data_bytes
    assert TEST_PASSWORD.encode() not in data_bytes

def test_auto_lock_setting_persists_across_restart(client, app):
    state = perform_setup(client, app)
    page = client.get("/settings")
    response = client.post(
        "/settings/general",
        data={"csrf": csrf_from(page), "auto_lock_seconds": "120"},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert state.settings.auto_lock_seconds == 120

    second = create_app(
        Settings.load(data_dir=state.settings.data_dir),
        sender_factory=app.extensions["test_senders"][0].__class__,
    )
    try:
        assert second.extensions["loockdoor"].settings.auto_lock_seconds == 120
        # Higiena: nie zostawiamy drugiej instancji z otwartymi sesjami.
        second.extensions["loockdoor"].sessions.cleanup()
    finally:
        second.extensions["loockdoor"].sessions._sessions.clear()


def test_settings_validation_and_password_change(client, app):
    state = perform_setup(client, app)
    page = client.get("/settings")
    token = csrf_from(page)
    response = client.post(
        "/settings/general",
        data={"csrf": token, "auto_lock_seconds": "1"},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert state.settings.auto_lock_seconds == 30

    page = client.get("/settings")
    token = csrf_from(page)
    response = client.post(
        "/settings/password",
        data={
            "csrf": token,
            "old_password": "zupelnie-zle-haslo-000",
            "new_password": "nowe-bardzo-dlugie-haslo-456",
            "confirm": "nowe-bardzo-dlugie-haslo-456",
        },
    )
    assert response.status_code == 200
    assert "Nieprawidłowe hasło" in response.get_data(as_text=True)

    page = client.get("/settings")
    response = client.post(
        "/settings/password",
        data={
            "csrf": csrf_from(page),
            "old_password": TEST_PASSWORD,
            "new_password": "nowe-bardzo-dlugie-haslo-456",
            "confirm": "nowe-bardzo-dlugie-haslo-456",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    client.post("/logout", data={"csrf": csrf_from(client.get("/dashboard"))})
    page = client.get("/login")
    response = client.post(
        "/login",
        data={"csrf": csrf_from(page), "password": TEST_PASSWORD},
    )
    assert response.status_code == 200
    page = client.get("/login")
    response = client.post(
        "/login",
        data={"csrf": csrf_from(page), "password": "nowe-bardzo-dlugie-haslo-456"},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert "/otp" in response.headers["Location"]

def test_folder_import_zip_search_and_trash(client, app):
    state = perform_setup(client, app)
    vault_id = create_vault(client, "Foldery")
    page = client.get(f"/vaults/{vault_id}")
    response = client.post(
        f"/vaults/{vault_id}/import",
        data={
            "csrf": csrf_from(page),
            "parent_id": "",
            "relative": ["Folder/a.txt", "Folder/Sub/b.txt"],
            "files": [
                (io.BytesIO(b"tresc-a"), "a.txt"),
                (io.BytesIO(b"tresc-b"), "b.txt"),
            ],
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert response.status_code == 302
    session = next(
        item for item in state.sessions._sessions.values() if item.authenticated
    )
    key = bytearray(state.sessions.get_vault_key(session, vault_id))
    ctx = state.vaults.load_with_key(vault_id, key)
    try:
        roots = state.vaults.children(ctx, None)
        assert [node["name"] for node in roots] == ["Folder"]
        folder = roots[0]
        children = state.vaults.children(ctx, folder["id"])
        assert {node["name"] for node in children} == {"a.txt", "Sub"}
        sub = next(node for node in children if node["name"] == "Sub")
        assert [node["name"] for node in state.vaults.children(ctx, sub["id"])] == ["b.txt"]
    finally:
        from core.encryption import wipe

        wipe(key)

    archive = client.get(f"/vaults/{vault_id}/nodes/{folder['id']}/download")
    assert archive.status_code == 200
    with zipfile.ZipFile(io.BytesIO(archive.data)) as zipped:
        names = set(zipped.namelist())
        assert "Folder/a.txt" in names
        assert "Folder/Sub/b.txt" in names
        assert zipped.read("Folder/a.txt") == b"tresc-a"

    search = client.get(f"/vaults/{vault_id}/search?q=b.txt")
    assert search.status_code == 200
    assert "b.txt" in search.get_data(as_text=True)

    page = client.get(f"/vaults/{vault_id}")
    response = client.post(
        f"/vaults/{vault_id}/nodes/{folder['id']}/trash",
        data={"csrf": csrf_from(page)},
        follow_redirects=False,
    )
    assert response.status_code == 302
    trash = client.get(f"/vaults/{vault_id}/trash")
    assert "Folder" in trash.get_data(as_text=True)
    page = client.get(f"/vaults/{vault_id}/trash")
    response = client.post(
        f"/vaults/{vault_id}/trash/{folder['id']}/restore",
        data={"csrf": csrf_from(page)},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert "Folder" in client.get(f"/vaults/{vault_id}").get_data(as_text=True)

def test_vault_lock_requires_password_to_unlock_again(client, app):
    perform_setup(client, app)
    vault_id = create_vault(client, "Blokowany")
    page = client.get(f"/vaults/{vault_id}")
    response = client.post(
        f"/vaults/{vault_id}/lock",
        data={"csrf": csrf_from(page)},
        follow_redirects=False,
    )
    assert response.status_code == 302
    locked = client.get(f"/vaults/{vault_id}")
    assert locked.status_code == 200
    assert "Odblokuj" in locked.get_data(as_text=True)
    response = client.post(
        f"/vaults/{vault_id}/unlock",
        data={"csrf": csrf_from(locked), "password": "zupelnie-zle-haslo-000"},
    )
    assert response.status_code == 200
    assert "Nieprawidłowe hasło" in response.get_data(as_text=True)
    page = client.get(f"/vaults/{vault_id}")
    response = client.post(
        f"/vaults/{vault_id}/unlock",
        data={"csrf": csrf_from(page), "password": TEST_PASSWORD},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert "ok=vault_unlocked" in response.headers["Location"]

def test_backup_web_flow_create_verify_download_restore_delete(client, app):
    state = perform_setup(client, app)
    vault_id = create_vault(client, "Kopia")
    import_bytes(client, vault_id, "umowa.txt", b"tresc-do-kopii")
    page = client.get("/backups")
    response = client.post(
        "/backups/create",
        data={
            "csrf": csrf_from(page),
            "passphrase": "kopia-haslo-123",
            "confirm": "kopia-haslo-123",
            "vault_ids": vault_id,
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert "ok=backup_created" in response.headers["Location"]
    page = client.get("/backups")
    html = page.get_data(as_text=True)
    match = re.search(r"loockdoor-\d{8}-\d{6}-[a-f0-9]{8}\.kvb", html)
    assert match
    filename = match.group(0)

    page = client.get("/backups")
    response = client.post(
        "/backups/verify",
        data={
            "csrf": csrf_from(page),
            "filename": filename,
            "passphrase": "zupelnie-zle-haslo-000",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert "err=invalid" in response.headers["Location"]
    page = client.get("/backups")
    response = client.post(
        "/backups/verify",
        data={
            "csrf": csrf_from(page),
            "filename": filename,
            "passphrase": "kopia-haslo-123",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert "ok=backup_verified" in response.headers["Location"]

    download = client.get(f"/backups/download/{filename}")
    assert download.status_code == 200
    assert download.data.startswith(b"KVBK")
    assert b"tresc-do-kopii" not in download.data

    page = client.get("/backups")
    response = client.post(
        "/backups/restore",
        data={
            "csrf": csrf_from(page),
            "filename": filename,
            "passphrase": "kopia-haslo-123",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert "ok=backup_restored" in response.headers["Location"]
    assert len(state.vaults.list_vaults(state.sessions._sessions[next(iter(state.sessions._sessions))].master_key)) == 2

    page = client.get("/backups")
    response = client.post(
        "/backups/delete",
        data={"csrf": csrf_from(page), "filename": filename},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert "ok=backup_deleted" in response.headers["Location"]
    assert not (state.settings.backups_dir / filename).exists()

