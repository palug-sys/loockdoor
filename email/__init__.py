"""Most do standardowej biblioteki `email`.

Katalog projektu zawiera pakiet `email/` (wymagany przez specyfikację), który
przesłania moduł standardowy `email`.  Bez tego mostu `smtplib` nie może
zaimportować `email.utils`/`email.message`.  Rozszerzamy ścieżkę wyszukiwania
o katalog biblioteki standardowej i wykonujemy jej inicjalizację w tej samej
przestrzeni nazw.
"""

from __future__ import annotations

import os as _os

_STDLIB_EMAIL_DIR = _os.path.join(_os.path.dirname(_os.__file__), "email")
if _STDLIB_EMAIL_DIR not in __path__:
    __path__.append(_STDLIB_EMAIL_DIR)

with open(_os.path.join(_STDLIB_EMAIL_DIR, "__init__.py"), "r", encoding="utf-8") as _fh:
    exec(  # noqa: S102 - celowe załadowanie modułu standardowego
        compile(
            _fh.read(),
            _os.path.join(_STDLIB_EMAIL_DIR, "__init__.py"),
            "exec",
        ),
        globals(),
    )
