#!/usr/bin/env python3
"""Uruchomienie loockdoor jako lokalnego serwera WWW.

Serwer nasłuchuje wyłącznie na 127.0.0.1.  Nie wystawiaj go do sieci LAN,
nie przekierowuj portu i nie używaj publicznego proxy.
"""

from __future__ import annotations

import errno
import fcntl
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path

from config import APP_NAME, APP_VERSION, Settings
from interface.app import create_app

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def _configure_logging(settings: Settings) -> None:
    settings.dirs["logs"].mkdir(parents=True, exist_ok=True, mode=0o700)
    log_file = settings.dirs["logs"] / "loockdoor.log"
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    try:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        os.chmod(log_file, 0o600)
        handlers.append(file_handler)
    except OSError:
        pass
    logging.basicConfig(
        level=logging.INFO,
        format=LOG_FORMAT,
        handlers=handlers,
        force=True,
    )
    for noisy in ("waitress", "werkzeug"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _acquire_instance_lock(settings: Settings):
    settings.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle = open(settings.lock_path, "a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        handle.close()
        if exc.errno in {errno.EACCES, errno.EAGAIN}:
            print(
                "loockdoor już działa na tym katalogu danych.\n"
                f"Zamknij poprzednią instancję lub usuń plik {settings.lock_path}, "
                "jeśli proces nie jest uruchomiony.",
                file=sys.stderr,
            )
            raise SystemExit(2) from exc
        raise
    try:
        os.chmod(settings.lock_path, 0o600)
    except OSError:
        pass
    handle.seek(0)
    handle.truncate()
    handle.write(f"{os.getpid()}\n")
    handle.flush()
    return handle


def _start_maintenance(app) -> threading.Event:
    """Lekki wątek czyszczący wygasłe sesje, OTP i pliki tymczasowe."""
    state = app.extensions["loockdoor"]
    stop = threading.Event()

    def worker() -> None:
        # Najpierw szybkie porządki, potem co 60 sekund.
        while not stop.is_set():
            try:
                state.sessions.cleanup()
                state.otp.cleanup()
                state.files.cleanup_temp()
                state.backups.sync_registry()
                state.db.execute("DELETE FROM login_failures WHERE ts < ?", (time.time() - 86400,))
            except Exception:
                logging.getLogger("loockdoor.maintenance").exception(
                    "Czyszczenie okresowe nie powiodło się."
                )
            stop.wait(60)

    thread = threading.Thread(target=worker, name="loockdoor-maintenance", daemon=True)
    thread.start()
    return stop


def _print_banner(app, settings: Settings) -> None:
    state = app.extensions["loockdoor"]
    url = f"http://127.0.0.1:{settings.port}/"
    print()
    print("=" * 62)
    print(f"  {APP_NAME} {APP_VERSION} — sejf lokalny")
    print("=" * 62)
    print(f"  Adres:        {url}")
    print(f"  Katalog danych: {settings.data_dir}")
    print("  Serwer działa wyłącznie lokalnie (127.0.0.1).")
    if not state.key_manager.is_initialized():
        token_path = settings.data_dir / "setup.token"
        token = ""
        try:
            token = token_path.read_text(encoding="utf-8").strip()
        except OSError:
            pass
        print()
        print("  PIERWSZE URUCHOMIENIE")
        print("  Otwórz stronę i przejdź do konfiguracji.")
        print("  Kod konfiguracji (jednorazowy):")
        print(f"    {token or '(nie udało się odczytać setup.token)'}")
        print("  Kod jest widoczny tylko w tej konsoli. Nie publikuj go.")
    else:
        print("  Sejf jest skonfigurowany. Zaloguj się hasłem głównym.")
    print("=" * 62)
    print("  Zatrzymanie: Ctrl+C")
    print()


def _raise_interrupt(_signum=None, _frame=None) -> None:
    raise KeyboardInterrupt


def main() -> int:
    # SIGTERM (np. z systemowego menedżera) kończy serwer przez finally,
    # zwalniając blokadę instancji i zatrzymując wątek porządkowy.
    signal.signal(signal.SIGTERM, _raise_interrupt)
    settings = Settings.load()
    settings.ensure_directories()
    _configure_logging(settings)
    lock_handle = _acquire_instance_lock(settings)

    app = create_app(settings)
    stop = _start_maintenance(app)
    _print_banner(app, settings)

    try:
        from waitress import serve

        serve(
            app,
            host="127.0.0.1",
            port=settings.port,
            threads=8,
            connection_limit=64,
            channel_timeout=300,
            cleanup_interval=30,
            ident="loockdoor",
            url_scheme="http",
        )
    except OSError as exc:
        print(f"Nie można uruchomić serwera: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        try:
            lock_handle.close()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
