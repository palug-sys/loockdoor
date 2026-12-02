"""Lokalna aplikacja WWW loockdoor (Flask, wyłącznie localhost).

Serwer wiąże się z 127.0.0.1 w `main.py`.  Ten moduł odpowiada za trasy,
ciasteczka sesyjne, CSRF i renderowanie interfejsu.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import secrets
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

from flask import (
    Flask,
    Request as FlaskRequest,
    Response,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    stream_with_context,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge

from config import APP_NAME, APP_VERSION, Settings
from core.authentication import AuthError, AuthLocked, AuthManager, SetupError
from core.backup_manager import BackupError, BackupManager
from core.encryption import wipe
from core.file_manager import FileManager
from core.key_manager import KeyManager
from core.otp import OTPConfigurationError, OTPManager, OTPRateLimited
from core.security import (
    constant_time_eq,
    disk_usage,
    format_timestamp,
    free_space,
    human_size,
    normalize_name,
    sanitize_download_name,
    PathValidationError,
    secure_unlink,
    utc_now_iso,
    validate_node_id,
    validate_vault_id,
)
from core.session import SessionStore
from core.vault_manager import (
    SearchResult,
    VaultContext,
    VaultCorrupt,
    VaultError,
    VaultManager,
    VaultNotFound,
)
from database.database import Database
from email.smtp_client import SMTPConfig, create_sender
from logs.audit import AuditLog, label_for, severity_label, icon_for

logger = logging.getLogger("loockdoor.web")

COOKIE_NAME = "loockdoor_session"
PER_PAGE = 30

OK_MESSAGES = {
    "logged_out": "Wylogowano. Klucze zostały usunięte z pamięci.",
    "vault_created": "Utworzono nowy sejf.",
    "vault_unlocked": "Sejf odblokowany.",
    "vault_locked": "Sejf zablokowany.",
    "vault_renamed": "Zmieniono nazwę sejfu.",
    "folder_created": "Utworzono folder.",
    "imported": "Pliki zostały zaszyfrowane i dodane do sejfu.",
    "renamed": "Zmieniono nazwę elementu.",
    "moved": "Przeniesiono element.",
    "trashed": "Element przeniesiono do kosza.",
    "restored": "Element przywrócono z kosza.",
    "purged": "Element trwale usunięto.",
    "trash_empty": "Kosz został opróżniony.",
    "settings_saved": "Zapisano ustawienia.",
    "smtp_saved": "Zapisano konfigurację SMTP.",
    "smtp_ok": "Połączenie SMTP działa poprawnie.",
    "password_changed": "Zmieniono hasło główne.",
    "backup_created": "Utworzono i zweryfikowano zaszyfrowaną kopię zapasową.",
    "backup_verified": "Kopia zapasowa przeszła weryfikację integralności.",
    "backup_restored": "Przywrócono sejf z kopii zapasowej.",
    "backup_deleted": "Usunięto plik kopii zapasowej.",
    "integrity_ok": "Wszystkie pliki przeszły kontrolę integralności.",
    "integrity_fail": "Wykryto uszkodzone pliki. Szczegóły w dzienniku zdarzeń.",
    "otp_resent": "Wysłano nowy kod weryfikacyjny.",
    "code_sent": "Kod weryfikacyjny został wysłany.",
}

ERR_MESSAGES = {
    "login_required": "Zaloguj się, aby kontynuować.",
    "session_expired": "Sesja wygasła. Zaloguj się ponownie.",
    "otp_expired": "Kod wygasł lub został unieważniony. Zaloguj się ponownie.",
    "not_found": "Nie znaleziono wskazanego elementu.",
    "invalid": "Nieprawidłowe dane wejściowe.",
    "corrupt": "Dane są uszkodzone lub nie można ich odczytać.",
    "smtp_config": "SMTP nie jest skonfigurowany. Uzupełnij dane w ustawieniach.",
    "smtp_send": "Nie udało się wysłać kodu. Spróbuj ponownie za chwilę.",
    "smtp_fail": "Test połączenia SMTP nie powiódł się. Sprawdź konfigurację.",
    "forbidden": "Brak dostępu.",
    "too_large": "Przesyłane dane są zbyt duże.",
}

SETUP_TOKEN_FILE = "setup.token"


@dataclass
class AppState:
    settings: Settings
    db: Database
    key_manager: KeyManager
    sessions: SessionStore
    audit: AuditLog
    vaults: VaultManager
    files: FileManager
    backups: BackupManager
    otp: OTPManager
    auth: AuthManager
    setup_token: str = ""
    started_at: float = field(default_factory=time.time)


def _hostname_allowed(host: str) -> bool:
    if not host:
        return False
    value = host.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        hostname = value[1:end] if end != -1 else value
    else:
        hostname = value.split(":", 1)[0]
    return hostname in {"127.0.0.1", "localhost", "::1"} or value == "::1"


def _mask_email(address: str) -> str:
    if "@" not in address:
        return address
    local, domain = address.split("@", 1)
    if len(local) <= 2:
        masked = local[:1] + "*"
    else:
        masked = local[:2] + "*" * min(6, max(1, len(local) - 2))
    return f"{masked}@{domain}"


def _details_dict(value: str | None) -> dict[str, Any]:
    if not value:
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _safe_next(default: str) -> str:
    target = request.form.get("next") or request.args.get("next") or ""
    if target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return default


def _notice() -> tuple[str, str] | None:
    ok = request.args.get("ok")
    if ok in OK_MESSAGES:
        return ("success", OK_MESSAGES[ok])
    err = request.args.get("err")
    if err in ERR_MESSAGES:
        return ("error", ERR_MESSAGES[err])
    return None


def _page_arg() -> int:
    try:
        page = int(request.args.get("page", "1"))
    except (TypeError, ValueError):
        page = 1
    return max(1, min(page, 100000))


def _setup_token_path(settings: Settings) -> Path:
    return settings.data_dir / SETUP_TOKEN_FILE


def create_app(
    settings: Settings | None = None,
    *,
    sender_factory: Any | None = None,
) -> Flask:
    settings = settings or Settings.load()
    settings.ensure_directories()

    db = Database(settings.db_path)
    db.initialize()
    # Ustawienia zmienione w panelu muszą przetrwać restart serwera.
    persisted_auto_lock = db.get_int_setting(
        "auto_lock_seconds", settings.auto_lock_seconds
    )
    settings.auto_lock_seconds = max(30, min(3600, persisted_auto_lock))
    audit = AuditLog(db)
    key_manager = KeyManager(settings)
    sessions = SessionStore(settings, audit=audit)
    vaults = VaultManager(settings, key_manager, audit=audit)
    files = FileManager(settings, vaults, audit=audit)
    backups = BackupManager(settings, key_manager, vaults, db, audit=audit)
    otp_manager = OTPManager(db, settings, create_sender(settings), audit=audit)
    auth = AuthManager(
        settings,
        db,
        key_manager,
        otp_manager,
        sessions,
        vaults,
        audit=audit,
        sender_factory=sender_factory or create_sender,
    )

    setup_token = ""
    token_path = _setup_token_path(settings)
    if key_manager.is_initialized():
        # Token konfiguracyjny nie jest już potrzebny po utworzeniu sejfu.
        with contextlib.suppress(OSError):
            token_path.unlink(missing_ok=True)
    else:
        try:
            if token_path.is_file():
                setup_token = token_path.read_text("utf-8").strip()
                with contextlib.suppress(OSError):
                    token_path.chmod(0o600)
            if not setup_token:
                setup_token = secrets.token_urlsafe(32)
                fd = os.open(
                    str(token_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
                )
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(setup_token + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                with contextlib.suppress(OSError):
                    token_path.chmod(0o600)
        except OSError:
            setup_token = ""

    state = AppState(
        settings=settings,
        db=db,
        key_manager=key_manager,
        sessions=sessions,
        audit=audit,
        vaults=vaults,
        files=files,
        backups=backups,
        otp=otp_manager,
        auth=auth,
        setup_token=setup_token,
    )

    class VaultRequest(FlaskRequest):
        tmp_dir = settings.tmp_dir

        def _get_file_stream(self, *args: Any, **kwargs: Any) -> Any:  # noqa: D401
            import tempfile

            self.tmp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            return tempfile.SpooledTemporaryFile(
                max_size=1024 * 1024, mode="w+b", dir=str(self.tmp_dir)
            )

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
        static_url_path="/static",
    )
    app.request_class = VaultRequest
    app.config.update(
        SECRET_KEY=settings.load_or_create_secret(),
        MAX_CONTENT_LENGTH=settings.max_upload_bytes + 64 * 1024 * 1024,
        SEND_FILE_MAX_AGE_DEFAULT=0,
        JSON_AS_ASCII=False,
        TRUSTED_HOSTS=None,
    )
    app.extensions["loockdoor"] = state
    app.json.ensure_ascii = False

    # ------------------------------------------------------------------ hooks
    @app.before_request
    def _guard() -> Any:
        if not _hostname_allowed(request.host):
            abort(400, description="Niedozwolony nagłówek Host.")
        if request.endpoint == "static":
            return None

        cookie = request.cookies.get(COOKIE_NAME)
        session = sessions.get(cookie, touch=False) if cookie else None
        if session is None:
            session = sessions.create()
        g.session = session

        if sessions.absolute_expired(session):
            sessions.destroy(session)
            session = sessions.create()
            g.session = session
            if request.endpoint not in PUBLIC_ENDPOINTS and request.method == "GET":
                return redirect(url_for("login", err="session_expired"))

        public = request.endpoint in PUBLIC_ENDPOINTS
        if sessions.should_auto_lock(session):
            sessions.lock(session, "idle")
            if not public:
                return redirect(url_for("login", locked=1))

        if session.authenticated:
            sessions.begin_request(session)
            g.request_counted = True
            session.last_seen = sessions.clock()

        if request.method == "POST":
            submitted = (
                request.form.get("csrf")
                or request.headers.get("X-CSRF-Token")
                or ""
            )
            if not submitted or not constant_time_eq(submitted, session.csrf):
                abort(400, description="Nieprawidłowy token bezpieczeństwa.")
        return None

    @app.after_request
    def _finalize(response: Response) -> Response:
        session = g.get("session")
        if session is not None:
            if g.get("destroyed"):
                response.delete_cookie(COOKIE_NAME, path="/")
            else:
                response.set_cookie(
                    COOKIE_NAME,
                    session.token,
                    max_age=settings.session_absolute_seconds,
                    httponly=True,
                    samesite="Strict",
                    secure=settings.secure_cookie,
                    path="/",
                )
            if g.get("request_counted"):
                sessions.end_request(session)
                g.request_counted = False
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
        )
        response.headers.setdefault("Cache-Control", "no-store, max-age=0")
        return response

    @app.context_processor
    def _inject() -> dict[str, Any]:
        session = g.get("session")
        return {
            "app_name": APP_NAME,
            "app_version": APP_VERSION,
            "csrf_token": session.csrf if session is not None else "",
            "current_session": session,
            "authenticated": bool(session and session.authenticated),
            "initialized": key_manager.is_initialized(),
            "smtp_configured": settings.smtp_configured,
            "otp_recipient_masked": _mask_email(settings.otp_recipient),
            "notice": _notice(),
            "human_size": human_size,
            "fmt_ts": format_timestamp,
            "event_label": label_for,
            "event_icon": icon_for,
            "severity_label": severity_label,
            "details_dict": _details_dict,
            "current_year": datetime.now(timezone.utc).year,
        }

    # ---------------------------------------------------------------- helpers
    def require_auth() -> Any:
        if not g.session.authenticated or g.session.master_key is None:
            return redirect(url_for("login", err="login_required"))
        return None

    @contextlib.contextmanager
    def vault_context(vault_id: str) -> Iterator[VaultContext | None]:
        validate_vault_id(vault_id)
        key = sessions.get_vault_key(g.session, vault_id)
        if key is None:
            yield None
            return
        ctx = vaults.load_with_key(vault_id, key)
        try:
            yield ctx
        finally:
            wipe(ctx.key)

    def current_keyring() -> bytes | bytearray:
        keyring = g.session.master_key
        if keyring is None:
            raise AuthError("Sesja wygasła.")
        return keyring

    def vault_list() -> list[Any]:
        return vaults.list_vaults(current_keyring(), sessions.unlocked_ids(g.session))

    def vault_title(vault_id: str) -> str:
        try:
            info = next(
                (item for item in vault_list() if item.id == vault_id), None
            )
        except Exception:
            return "Sejf"
        if info is None or info.corrupted:
            return "Sejf"
        return info.name

    def redirect_back(default: str) -> Any:
        return redirect(_safe_next(default))

    # ---------------------------------------------------------------- public
    @app.get("/")
    def welcome() -> Any:
        if g.session.authenticated:
            return redirect(url_for("dashboard"))
        return render_template("welcome.html")

    @app.get("/healthz")
    def healthz() -> Any:
        return jsonify({"status": "ok", "app": APP_NAME, "version": APP_VERSION})

    @app.route("/setup", methods=["GET", "POST"])
    def setup() -> Any:
        if key_manager.is_initialized():
            return redirect(url_for("login"))
        error = ""
        form = {
            "host": settings.smtp_host,
            "port": settings.smtp_port,
            "security": settings.smtp_security,
            "user": settings.smtp_user,
            "from": settings.effective_from_address,
            "timeout": settings.smtp_timeout,
        }
        if request.method == "POST":
            submitted = request.form.get("setup_token", "")
            form.update(
                {
                    "host": request.form.get("host", "").strip(),
                    "port": request.form.get("port", "587").strip(),
                    "security": request.form.get("security", "starttls"),
                    "user": request.form.get("user", "").strip(),
                    "from": request.form.get("from", "").strip(),
                    "timeout": request.form.get("timeout", "30").strip(),
                }
            )
            password = request.form.get("password", "")
            confirm = request.form.get("confirm", "")
            if not state.setup_token or not constant_time_eq(
                submitted, state.setup_token
            ):
                error = "Nieprawidłowy kod konfiguracji. Znajdziesz go w konsoli serwera."
            else:
                try:
                    port = int(form["port"])
                    timeout = int(form["timeout"])
                except (TypeError, ValueError):
                    error = "Nieprawidłowy port lub limit czasu SMTP."
                if not error:
                    try:
                        auth.begin_setup(
                            g.session,
                            password=password,
                            confirm=confirm,
                            smtp_values={
                                "host": form["host"],
                                "port": port,
                                "security": form["security"],
                                "user": form["user"],
                                "password": request.form.get("smtp_password", ""),
                                "from": form["from"],
                                "timeout": timeout,
                            },
                        )
                    except AuthLocked as exc:
                        error = str(exc)
                    except SetupError as exc:
                        error = str(exc)
                    except Exception:
                        logger.exception("Konfiguracja nie powiodła się.")
                        error = (
                            "Nie udało się zakończyć konfiguracji. Sprawdź dane SMTP "
                            "i spróbuj ponownie."
                        )
                    else:
                        return redirect(url_for("setup_verify"))
        return render_template(
            "setup.html", error=error, form=form, setup_token_required=True
        )

    @app.route("/setup/verify", methods=["GET", "POST"])
    def setup_verify() -> Any:
        if not sessions.setup_active(g.session):
            if key_manager.is_initialized():
                return redirect(url_for("login"))
            return redirect(url_for("setup"))
        error = ""
        if request.method == "POST":
            result = auth.verify_setup(g.session, request.form.get("code", ""))
            if result.ok:
                return redirect(url_for("dashboard", ok="code_sent"))
            error = _otp_error(result)
        return render_template("otp.html", error=error, setup_mode=True, resend=False)

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Any:
        if g.session.authenticated:
            return redirect(url_for("dashboard"))
        if sessions.pending_valid(g.session):
            return redirect(url_for("otp"))
        if not key_manager.is_initialized():
            return redirect(url_for("setup"))
        error = ""
        if request.method == "POST":
            password = request.form.get("password", "")
            try:
                if (
                    g.session.lock_reason == "idle"
                    and sessions.can_skip_otp(g.session)
                ):
                    done = auth.unlock(g.session, password)
                    if done:
                        return redirect(url_for("dashboard"))
                    return redirect(url_for("otp"))
                auth.login_with_password(g.session, password)
            except AuthLocked as exc:
                error = str(exc)
            except AuthError as exc:
                error = str(exc)
            except OTPConfigurationError:
                return redirect(url_for("otp", err="smtp_config"))
            except Exception:
                logger.exception("Wysyłka kodu podczas logowania nie powiodła się.")
                return redirect(url_for("otp", err="smtp_send"))
            else:
                return redirect(url_for("otp", ok="code_sent"))
        return render_template(
            "login.html",
            error=error,
            locked=request.args.get("locked") == "1",
        )

    @app.route("/otp", methods=["GET", "POST"])
    def otp() -> Any:
        if g.session.authenticated:
            return redirect(url_for("dashboard"))
        if not sessions.pending_valid(g.session):
            return redirect(url_for("login", err="otp_expired"))
        error = ""
        if request.method == "POST":
            result = auth.verify_login(g.session, request.form.get("code", ""))
            if result.ok:
                return redirect(url_for("dashboard"))
            if result.reason in {"expired", "no_challenge", "too_many_attempts", "no_pending"}:
                return redirect(url_for("login", err="otp_expired"))
            error = _otp_error(result)
        remaining = max(0, int(g.session.pending_until - sessions.clock()))
        cooldown = otp_manager.seconds_until_resend("login")
        return render_template(
            "otp.html",
            error=error,
            setup_mode=False,
            resend=True,
            remaining=remaining,
            cooldown=cooldown,
        )

    @app.post("/otp/resend")
    def otp_resend() -> Any:
        try:
            auth.resend_login_code(g.session)
        except AuthLocked as exc:
            return redirect(url_for("otp", err="smtp_send"))
        except AuthError:
            return redirect(url_for("login", err="otp_expired"))
        except Exception:
            logger.exception("Ponowna wysyłka OTP nie powiodła się.")
            return redirect(url_for("otp", err="smtp_send"))
        return redirect(url_for("otp", ok="otp_resent"))

    @app.post("/logout")
    def logout() -> Any:
        auth.logout(g.session)
        g.destroyed = True
        return redirect(url_for("welcome", ok="logged_out"))

    @app.post("/lock")
    def lock() -> Any:
        auth.lock(g.session, "manual")
        return redirect(url_for("login", locked=1))

    @app.get("/unlock")
    def unlock_page() -> Any:
        return redirect(url_for("login", locked=1))

    # --------------------------------------------------------------- dashboard
    @app.get("/dashboard")
    def dashboard() -> Any:
        guard = require_auth()
        if guard:
            return guard
        infos = vault_list()
        totals = {
            "vaults": len(infos),
            "files": sum(item.file_count for item in infos),
            "folders": sum(item.folder_count for item in infos),
            "size": sum(item.total_size for item in infos),
            "locked": sum(1 for item in infos if item.locked),
            "corrupted": sum(1 for item in infos if item.corrupted),
        }
        disk = disk_usage(settings.data_dir)
        free = free_space(settings.data_dir)
        recent = audit.recent(8)
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(
            timespec="seconds"
        )
        row = db.fetchone(
            "SELECT COUNT(*) AS c FROM audit_events WHERE ts >= ? "
            "AND severity IN ('warning','critical')",
            (cutoff,),
        )
        warnings = int(row["c"] or 0) if row else 0
        integrity = db.list_audit(event="security.integrity_check", limit=1)
        return render_template(
            "dashboard.html",
            infos=infos,
            totals=totals,
            disk=disk,
            free=free,
            recent=recent,
            warnings=warnings,
            integrity=integrity[0] if integrity else None,
            auto_lock=settings.auto_lock_seconds,
        )

    # ------------------------------------------------------------------ vaults
    @app.get("/vaults")
    def vaults_page() -> Any:
        guard = require_auth()
        if guard:
            return guard
        return render_template("vaults.html", infos=vault_list())

    @app.post("/vaults/create")
    def vault_create() -> Any:
        guard = require_auth()
        if guard:
            return guard
        name = request.form.get("name", "")
        try:
            clean = normalize_name(name)
            if len(clean) > 80:
                raise VaultError("Nazwa sejfu jest zbyt dłuża.")
            info = vaults.create_vault(clean, current_keyring())
            key = vaults.unlock_key(info.id, current_keyring())
            sessions.store_vault_key(g.session, info.id, key)
            wipe(key)
        except (VaultError, Exception) as exc:
            if not isinstance(exc, VaultError):
                logger.exception("Nie udało się utworzyć sejfu.")
            return redirect(url_for("vaults_page", err="invalid"))
        return redirect(url_for("vault_view", vault_id=info.id, ok="vault_created"))

    @app.route("/vaults/<vault_id>", methods=["GET"])
    def vault_view(vault_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            validate_vault_id(vault_id)
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return render_template(
                        "vault_unlock.html",
                        vault_id=vault_id,
                        vault_name=vault_title(vault_id),
                    )
                parent_id = request.args.get("d") or None
                if parent_id:
                    try:
                        validate_node_id(parent_id)
                        node = vaults.get_node(ctx, parent_id)
                        if node.get("type") != "dir":
                            raise VaultNotFound("To nie jest folder.")
                    except (VaultNotFound, ValueError):
                        return redirect(url_for("vault_view", vault_id=vault_id, err="not_found"))
                children = vaults.children(ctx, parent_id)
                crumbs = vaults.breadcrumbs(ctx, parent_id)
                options = vaults.folder_options(ctx)
                stats = vaults.stats(ctx)
                trash_count = len(vaults.trash_roots(ctx))
                return render_template(
                    "vault.html",
                    vault_id=vault_id,
                    vault_name=ctx.name,
                    parent_id=parent_id,
                    children=children,
                    crumbs=crumbs,
                    options=options,
                    stats=stats,
                    trash_count=trash_count,
                )
        except VaultCorrupt:
            return redirect(url_for("vaults_page", err="corrupt"))
        except VaultNotFound:
            return redirect(url_for("vaults_page", err="not_found"))

    @app.post("/vaults/<vault_id>/unlock")
    def vault_unlock(vault_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        password = request.form.get("password", "")
        try:
            validate_vault_id(vault_id)
            key = auth.unlock_vault_key(g.session, vault_id, password)
            sessions.store_vault_key(g.session, vault_id, key)
            wipe(key)
        except AuthLocked as exc:
            return render_template(
                "vault_unlock.html",
                vault_id=vault_id,
                vault_name=vault_title(vault_id),
                error=str(exc),
            )
        except AuthError as exc:
            return render_template(
                "vault_unlock.html",
                vault_id=vault_id,
                vault_name=vault_title(vault_id),
                error=str(exc),
            )
        except Exception:
            logger.exception("Nie udało się odblokować sejfu.")
            return render_template(
                "vault_unlock.html",
                vault_id=vault_id,
                vault_name=vault_title(vault_id),
                error="Nie udało się odblokować sejfu.",
            )
        return redirect(url_for("vault_view", vault_id=vault_id, ok="vault_unlocked"))

    @app.post("/vaults/<vault_id>/lock")
    def vault_lock(vault_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            validate_vault_id(vault_id)
        except Exception:
            abort(404)
        sessions.lock_vault(g.session, vault_id)
        audit.record("vault.locked", vault_id=vault_id, details={"count": 1})
        return redirect(url_for("vault_view", vault_id=vault_id, ok="vault_locked"))

    @app.post("/vaults/<vault_id>/rename")
    def vault_rename(vault_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                vaults.rename_vault(vault_id, ctx.key, request.form.get("name", ""))
        except (VaultError, ValueError):
            return redirect(url_for("vaults_page", err="invalid"))
        return redirect_back(url_for("vault_view", vault_id=vault_id, ok="vault_renamed"))

    @app.post("/vaults/<vault_id>/folders")
    def folder_create(vault_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        parent_id = request.form.get("parent_id") or None
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                vaults.create_folder(vault_id, ctx.key, parent_id, request.form.get("name", ""))
        except (VaultError, ValueError):
            return redirect_back(url_for("vault_view", vault_id=vault_id, err="invalid"))
        return redirect_back(
            url_for("vault_view", vault_id=vault_id, d=parent_id, ok="folder_created")
        )

    # ------------------------------------------------------------------ import
    @app.post("/vaults/<vault_id>/import")
    def vault_import(vault_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest"
        parent_id = request.form.get("parent_id") or None
        uploads = request.files.getlist("files")
        relatives = request.form.getlist("relative")
        if not uploads:
            payload = {"ok": False, "error": "Nie wybrano żadnych plików."}
            return (jsonify(payload), 400) if ajax else redirect_back(
                url_for("vault_view", vault_id=vault_id, err="invalid")
            )
        if len(uploads) > settings.max_files_per_upload:
            payload = {"ok": False, "error": "Zbyt wiele plików w jednej operacji."}
            return (jsonify(payload), 400) if ajax else redirect_back(
                url_for("vault_view", vault_id=vault_id, err="invalid")
            )
        imported = 0
        failed = 0
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    payload = {"ok": False, "error": "Sejf jest zablokowany."}
                    return (jsonify(payload), 403) if ajax else redirect(
                        url_for("vault_view", vault_id=vault_id)
                    )
                for index, upload in enumerate(uploads):
                    relative = (
                        relatives[index]
                        if index < len(relatives) and relatives[index]
                        else upload.filename or "plik"
                    )
                    try:
                        parts = [
                            part
                            for part in str(relative).replace("\\", "/").split("/")
                            if part not in {"", "."}
                        ]
                        if any(part == ".." for part in parts):
                            raise VaultError("Nieprawidłowa ścieżka pliku.")
                        if not parts:
                            raise VaultError("Pusta nazwa pliku.")
                        filename = normalize_name(parts[-1])
                        target = parent_id
                        for part in parts[:-1]:
                            clean = normalize_name(part)
                            target = vaults.ensure_folder(
                                vault_id, ctx.key, target, clean
                            )
                        files.import_upload(
                            ctx, upload.stream, filename, parent_id=target
                        )
                        imported += 1
                    except Exception:
                        failed += 1
                        logger.warning("Import jednego pliku nie powiódł się.")
        except Exception:
            logger.exception("Import plików nie powiódł się.")
            payload = {"ok": False, "error": "Import nie powiódł się."}
            return (jsonify(payload), 500) if ajax else redirect_back(
                url_for("vault_view", vault_id=vault_id, err="invalid")
            )
        if ajax:
            return jsonify({"ok": imported > 0, "imported": imported, "failed": failed})
        target = url_for("vault_view", vault_id=vault_id, d=parent_id)
        return redirect(target + ("?ok=imported" if imported else "?err=invalid"))

    # ------------------------------------------------------------------ nodes
    @app.get("/vaults/<vault_id>/nodes/<node_id>/download")
    def node_download(vault_id: str, node_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            validate_vault_id(vault_id)
            validate_node_id(node_id)
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                node = vaults.get_node(ctx, node_id)
                plan = files.prepare_download(ctx, node)
        except VaultCorrupt:
            return redirect(url_for("vaults_page", err="corrupt"))
        except (VaultError, ValueError):
            return redirect(url_for("vault_view", vault_id=vault_id, err="not_found"))
        if plan.kind == "file" and plan.path is not None:
            response = send_file(
                plan.path,
                as_attachment=True,
                download_name=plan.filename,
                mimetype="application/octet-stream",
                max_age=0,
            )
            path = plan.path
            response.call_on_close(lambda: secure_unlink(path, scrub=True))
            return response
        assert plan.chunks is not None
        response = Response(
            stream_with_context(iter(plan.chunks)), mimetype="application/octet-stream"
        )
        response.headers["Content-Disposition"] = (
            f"attachment; filename=\"download\"; filename*=UTF-8''{quote(plan.filename)}"
        )
        response.headers["Content-Length"] = str(plan.size)
        return response

    @app.post("/vaults/<vault_id>/nodes/<node_id>/rename")
    def node_rename(vault_id: str, node_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                vaults.rename_node(
                    vault_id, ctx.key, node_id, request.form.get("name", "")
                )
        except (VaultError, ValueError):
            return redirect_back(url_for("vault_view", vault_id=vault_id, err="invalid"))
        return redirect_back(url_for("vault_view", vault_id=vault_id, ok="renamed"))

    @app.post("/vaults/<vault_id>/nodes/<node_id>/move")
    def node_move(vault_id: str, node_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        target = request.form.get("target_id") or None
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                vaults.move_node(vault_id, ctx.key, node_id, target)
        except (VaultError, ValueError):
            return redirect_back(url_for("vault_view", vault_id=vault_id, err="invalid"))
        return redirect_back(url_for("vault_view", vault_id=vault_id, ok="moved"))

    @app.post("/vaults/<vault_id>/nodes/<node_id>/trash")
    def node_trash(vault_id: str, node_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                vaults.trash_node(vault_id, ctx.key, node_id)
        except (VaultError, ValueError):
            return redirect_back(url_for("vault_view", vault_id=vault_id, err="invalid"))
        return redirect_back(url_for("vault_view", vault_id=vault_id, ok="trashed"))

    # ------------------------------------------------------------------ search
    @app.get("/vaults/<vault_id>/search")
    def vault_search(vault_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        query = request.args.get("q", "").strip()[:120]
        node_type = request.args.get("type") or None
        if node_type not in {"file", "dir"}:
            node_type = None
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                results: list[SearchResult] = []
                if query or node_type:
                    results = vaults.search(ctx, query, node_type=node_type)
                return render_template(
                    "search.html",
                    vault_id=vault_id,
                    vault_name=ctx.name,
                    results=results,
                    query=query,
                    node_type=node_type,
                )
        except VaultCorrupt:
            return redirect(url_for("vaults_page", err="corrupt"))

    # ------------------------------------------------------------------- trash
    @app.get("/vaults/<vault_id>/trash")
    def trash_page(vault_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                roots = vaults.trash_roots(ctx)
                return render_template(
                    "trash.html", vault_id=vault_id, vault_name=ctx.name, roots=roots
                )
        except VaultCorrupt:
            return redirect(url_for("vaults_page", err="corrupt"))

    @app.post("/vaults/<vault_id>/trash/<node_id>/restore")
    def trash_restore(vault_id: str, node_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                vaults.restore_node(vault_id, ctx.key, node_id)
        except (VaultError, ValueError):
            return redirect(url_for("trash_page", vault_id=vault_id, err="invalid"))
        return redirect(url_for("trash_page", vault_id=vault_id, ok="restored"))

    @app.post("/vaults/<vault_id>/trash/<node_id>/purge")
    def trash_purge(vault_id: str, node_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                vaults.purge_node(vault_id, ctx.key, node_id)
        except (VaultError, ValueError):
            return redirect(url_for("trash_page", vault_id=vault_id, err="invalid"))
        return redirect(url_for("trash_page", vault_id=vault_id, ok="purged"))

    @app.post("/vaults/<vault_id>/trash/empty")
    def trash_empty(vault_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                vaults.purge_all_trash(vault_id, ctx.key)
        except (VaultError, ValueError):
            return redirect(url_for("trash_page", vault_id=vault_id, err="invalid"))
        return redirect(url_for("trash_page", vault_id=vault_id, ok="trash_empty"))

    @app.post("/vaults/<vault_id>/integrity")
    def vault_integrity(vault_id: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            with vault_context(vault_id) as ctx:
                if ctx is None:
                    return redirect(url_for("vault_view", vault_id=vault_id))
                result = files.verify_vault(ctx)
        except VaultCorrupt:
            return redirect(url_for("vaults_page", err="corrupt"))
        audit.record(
            "security.integrity_check",
            vault_id=vault_id,
            severity="info" if result["ok"] else "critical",
            details={
                "files": result["checked"],
                "verified": result["ok"],
                "bytes": result["bytes"],
            },
        )
        code = "integrity_ok" if result["ok"] else "integrity_fail"
        return redirect(url_for("vault_view", vault_id=vault_id, ok=code))

    # ---------------------------------------------------------------- settings
    def settings_context(**extra: Any) -> dict[str, Any]:
        context: dict[str, Any] = {
            "auto_lock": settings.auto_lock_seconds,
            "smtp": settings.masked_smtp(),
            "recipient": settings.otp_recipient,
            "recipient_masked": _mask_email(settings.otp_recipient),
            "session_absolute_hours": round(settings.session_absolute_seconds / 3600),
            "reauth_grace_minutes": round(settings.reauth_otp_grace_seconds / 60),
            "login_max_attempts": settings.login_max_attempts,
            "login_lockout_minutes": round(settings.login_lockout_seconds / 60),
            "otp_ttl_minutes": max(1, settings.otp_ttl_seconds // 60),
            "otp_max_attempts": settings.otp_max_attempts,
        }
        context.update(extra)
        return context

    @app.get("/settings")
    def settings_page() -> Any:
        guard = require_auth()
        if guard:
            return guard
        return render_template("settings.html", **settings_context())

    @app.post("/settings/general")
    def settings_general() -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            value = int(request.form.get("auto_lock_seconds", "300"))
        except (TypeError, ValueError):
            return redirect(url_for("settings_page", err="invalid"))
        value = max(30, min(3600, value))
        settings.auto_lock_seconds = value
        db.set_setting("auto_lock_seconds", str(value))
        audit.record("settings.updated", details={"count": 1})
        return redirect(url_for("settings_page", ok="settings_saved"))

    @app.post("/settings/smtp")
    def settings_smtp() -> Any:
        guard = require_auth()
        if guard:
            return guard
        values = {
            "host": request.form.get("host", "").strip(),
            "port": request.form.get("port", "587").strip(),
            "security": request.form.get("security", "starttls"),
            "user": request.form.get("user", "").strip(),
            "password": request.form.get("password", ""),
            "from": request.form.get("from", "").strip(),
            "timeout": request.form.get("timeout", "30").strip(),
        }
        try:
            config = SMTPConfig(
                host=values["host"],
                port=int(values["port"]),
                security=values["security"],
                user=values["user"],
                password=values["password"] or settings.smtp_password,
                from_address=values["from"],
                timeout=int(values["timeout"]),
            )
        except (TypeError, ValueError):
            return render_template(
                "settings.html",
                **settings_context(error="Nieprawidłowy port lub limit czasu SMTP."),
            )
        errors = config.validate()
        if errors:
            return render_template(
                "settings.html", **settings_context(error=errors[0])
            )
        settings.save_smtp(values)
        otp_manager.sender = create_sender(settings)
        audit.record("settings.smtp_updated", details={"count": 1})
        return redirect(url_for("settings_page", ok="smtp_saved"))

    @app.post("/settings/smtp/test")
    def settings_smtp_test() -> Any:
        guard = require_auth()
        if guard:
            return guard
        ok, message = create_sender(settings).test_connection()
        audit.record(
            "settings.smtp_tested",
            severity="info" if ok else "warning",
            details={"result": "ok" if ok else "fail"},
        )
        return render_template(
            "settings.html",
            **settings_context(smtp_result=(ok, message)),
        )

    @app.post("/settings/password")
    def settings_password() -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            auth.change_password(
                g.session,
                request.form.get("old_password", ""),
                request.form.get("new_password", ""),
                request.form.get("confirm", ""),
            )
        except AuthError as exc:
            return render_template(
                "settings.html", **settings_context(error=str(exc))
            )
        return redirect(url_for("settings_page", ok="password_changed"))

    # ----------------------------------------------------------------- history
    @app.get("/history")
    def history() -> Any:
        guard = require_auth()
        if guard:
            return guard
        page = _page_arg()
        event = request.args.get("event") or None
        severity = request.args.get("severity") or None
        if severity not in {"info", "warning", "critical"}:
            severity = None
        total = audit.count(event=event, severity=severity)
        pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
        page = min(page, pages)
        events = audit.search(
            limit=PER_PAGE, offset=(page - 1) * PER_PAGE, event=event, severity=severity
        )
        return render_template(
            "history.html",
            events=events,
            page=page,
            pages=pages,
            total=total,
            event=event,
            severity=severity,
            event_types=db.distinct_audit_events(),
        )

    # ----------------------------------------------------------------- backups
    @app.get("/backups")
    def backups_page() -> Any:
        guard = require_auth()
        if guard:
            return guard
        records = db.list_backups()
        return render_template(
            "backups.html",
            records=records,
            vaults=vault_list(),
            min_passphrase=settings.backup_min_passphrase,
        )

    @app.post("/backups/create")
    def backup_create() -> Any:
        guard = require_auth()
        if guard:
            return guard
        passphrase = request.form.get("passphrase", "")
        confirm = request.form.get("confirm", "")
        selected = request.form.getlist("vault_ids") or None
        try:
            backups.create_backup(
                passphrase,
                confirm,
                vault_ids=selected,
                keyring=current_keyring(),
            )
        except BackupError as exc:
            return render_template(
                "backups.html",
                records=db.list_backups(),
                vaults=vault_list(),
                min_passphrase=settings.backup_min_passphrase,
                error=str(exc),
            )
        except Exception:
            logger.exception("Nie udało się utworzyć kopii zapasowej.")
            return render_template(
                "backups.html",
                records=db.list_backups(),
                vaults=vault_list(),
                min_passphrase=settings.backup_min_passphrase,
                error="Nie udało się utworzyć kopii zapasowej.",
            )
        return redirect(url_for("backups_page", ok="backup_created"))

    @app.post("/backups/verify")
    def backup_verify() -> Any:
        guard = require_auth()
        if guard:
            return guard
        filename = request.form.get("filename", "")
        passphrase = request.form.get("passphrase", "")
        try:
            path = backups.get_backup_path(filename)
            info = backups.verify_backup(path, passphrase, deep=True)
        except BackupError as exc:
            return redirect(url_for("backups_page", err="invalid"))
        record = db.get_backup_by_filename(path.name)
        if record is not None:
            db.mark_backup_verified(record.id, utc_now_iso())
        return redirect(url_for("backups_page", ok="backup_verified"))

    @app.post("/backups/restore")
    def backup_restore() -> Any:
        guard = require_auth()
        if guard:
            return guard
        passphrase = request.form.get("passphrase", "")
        filename = request.form.get("filename", "")
        upload = request.files.get("backup")
        temp_path: Path | None = None
        try:
            if upload is not None and upload.filename:
                if not upload.filename.lower().endswith(".kvb"):
                    raise BackupError("Nieprawidłowy plik kopii.")
                temp_path = settings.tmp_dir / f"restore-{secrets.token_hex(8)}.kvb"
                with open(temp_path, "wb") as out:
                    while True:
                        block = upload.stream.read(1024 * 1024)
                        if not block:
                            break
                        out.write(block)
                os.chmod(temp_path, 0o600)
                path = temp_path
            elif filename:
                path = backups.get_backup_path(filename)
            else:
                raise BackupError("Nie wybrano kopii zapasowej.")
            backups.restore_backup(path, passphrase, current_keyring())
        except BackupError as exc:
            return render_template(
                "backups.html",
                records=db.list_backups(),
                vaults=vault_list(),
                min_passphrase=settings.backup_min_passphrase,
                error=str(exc),
            )
        except Exception:
            logger.exception("Przywracanie kopii nie powiodło się.")
            return render_template(
                "backups.html",
                records=db.list_backups(),
                vaults=vault_list(),
                min_passphrase=settings.backup_min_passphrase,
                error="Nie udało się przywrócić kopii zapasowej.",
            )
        finally:
            if temp_path is not None:
                secure_unlink(temp_path, scrub=True)
        return redirect(url_for("backups_page", ok="backup_restored"))

    @app.get("/backups/download/<path:filename>")
    def backup_download(filename: str) -> Any:
        guard = require_auth()
        if guard:
            return guard
        try:
            path = backups.get_backup_path(filename)
        except BackupError:
            abort(404)
        return send_file(
            path, as_attachment=True, download_name=path.name, max_age=0
        )

    @app.post("/backups/delete")
    def backup_delete() -> Any:
        guard = require_auth()
        if guard:
            return guard
        filename = request.form.get("filename", "")
        try:
            path = backups.get_backup_path(filename)
            secure_unlink(path, scrub=True)
        except (BackupError, OSError):
            return redirect(url_for("backups_page", err="not_found"))
        record = db.get_backup_by_filename(path.name)
        if record is not None:
            db.delete_backup_record(record.id)
        audit.record("backup.deleted", details={"count": 1})
        return redirect(url_for("backups_page", ok="backup_deleted"))

    # ------------------------------------------------------------- error pages
    @app.errorhandler(RequestEntityTooLarge)
    def too_large(_error: RequestEntityTooLarge) -> Any:
        return (
            render_template(
                "error.html",
                code=413,
                title="Zbyt duże dane",
                message="Przesyłany plik przekracza skonfigurowany limit.",
            ),
            413,
        )

    @app.errorhandler(400)
    def bad_request(error: Any) -> Any:
        message = getattr(error, "description", "Nieprawidłowe żądanie.")
        return (
            render_template(
                "error.html", code=400, title="Nieprawidłowe żądanie", message=message
            ),
            400,
        )

    @app.errorhandler(403)
    def forbidden(_error: Any) -> Any:
        return (
            render_template(
                "error.html",
                code=403,
                title="Brak dostępu",
                message="Ta operacja jest niedozwolona.",
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found(_error: Any) -> Any:
        return (
            render_template(
                "error.html",
                code=404,
                title="Nie znaleziono",
                message="Żądany zasób nie istnieje.",
            ),
            404,
        )

    @app.errorhandler(PathValidationError)
    def invalid_identifier(_error: Any) -> Any:
        return (
            render_template(
                "error.html",
                code=404,
                title="Nie znaleziono",
                message="Żądany zasób nie istnieje.",
            ),
            404,
        )

    @app.errorhandler(VaultError)
    @app.errorhandler(VaultCorrupt)
    def vault_error(error: Exception) -> Any:
        logger.warning("Błąd sejfu: %s", type(error).__name__)
        return (
            render_template(
                "error.html",
                code=500,
                title="Błąd sejfu",
                message="Nie można przetworzyć danych sejfu. Spróbuj ponownie.",
            ),
            500,
        )

    @app.errorhandler(500)
    def server_error(_error: Any) -> Any:
        return (
            render_template(
                "error.html",
                code=500,
                title="Błąd serwera",
                message="Wystąpił nieoczekiwany błąd. Szczegóły nie zawierają danych wrażliwych.",
            ),
            500,
        )

    PUBLIC_ENDPOINTS = {
        "static",
        "welcome",
        "healthz",
        "setup",
        "setup_verify",
        "login",
        "otp",
        "otp_resend",
    }

    otp_manager.cleanup()
    audit.record("app.started", details={"format": APP_VERSION})
    return app


def _otp_error(result: Any) -> str:
    reason = getattr(result, "reason", "")
    remaining = getattr(result, "attempts_remaining", 0)
    if reason == "invalid_format":
        return "Wpisz pełny 8-cyfrowy kod z wiadomości e-mail."
    if reason == "expired":
        return "Kod wygasł. Zaloguj się ponownie."
    if reason == "too_many_attempts":
        return "Przekroczono limit prób. Zaloguj się ponownie."
    if reason == "no_challenge" or reason == "no_pending":
        return "Brak aktywnego kodu. Zaloguj się ponownie."
    if reason == "invalid":
        if remaining:
            return f"Nieprawidłowy kod. Pozostałe próby: {remaining}."
        return "Nieprawidłowy kod."
    return "Nie udało się zweryfikować kodu."
