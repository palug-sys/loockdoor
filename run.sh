#!/data/data/com.termux/files/usr/bin/sh
# Uruchomienie loockdoor w Termux / proot.
set -eu
cd "$(dirname "$0")"

if command -v python3 >/dev/null 2>&1; then
    PYTHON=python3
elif [ -x /usr/bin/python3 ]; then
    PYTHON=/usr/bin/python3
else
    echo "Brak Pythona 3. Zainstaluj: pkg install python" >&2
    exit 1
fi

exec "$PYTHON" main.py
