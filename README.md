# loockdoor

Lokalny, szyfrowany sejf na pliki dla Androida (Termux) i komputerów.
Działa jako aplikacja WWW dostępna **wyłącznie z tego samego urządzenia** pod
`http://127.0.0.1:8765/`. Nie zawiera telemetrii, nie łączy się z chmurą i nie
wysyła plików nigdzie poza Twoje urządzenie.

> **Najważniejsze:** hasła głównego i kluczy nie da się odzyskać. Bez
> `instance/master.json` oraz hasła głównego dane pozostaną nieczytelne.

---

## Najważniejsze funkcje

- **AES-256-GCM** dla każdego pliku osobno, z losowym nonce i uwierzytelnionym
  nagłówkiem; wykrywanie modyfikacji i obcięcia pliku.
- **Argon2id** do wyprowadzania klucza z hasła głównego (parametry konfigurowalne).
- **Logowanie dwuskładnikowe:** hasło główne + 8-cyfrowy kod OTP wysyłany e-mailem.
- **Wiele niezależnych sejfów**, każdy z własnym kluczem; osobna blokada sejfu.
- **Nazwy plików i folderów są szyfrowane** — na dysku widać tylko losowe
  identyfikatory.
- Import plików, folderów i wielu plików naraz; eksport pojedynczych plików oraz
  folderów jako ZIP.
- **Kosz** z przywracaniem i trwałym usuwaniem.
- **Szyfrowane kopie zapasowe** z hasłem, weryfikacją integralności i przywracaniem.
- **Automatyczna blokada** po bezczynności (domyślnie 5 minut), blokada ręczna,
  ponowne uwierzytelnienie.
- Lokalny, sanityzowany **dziennik zdarzeń** bez haseł, kodów OTP, kluczy i treści.
- Wersjonowany format plików, zapis atomowy, ochrona przed path traversal,
  limit prób logowania i limit wysyłek OTP.

---

## Szybki start

```sh
cd loockdoor
cp .env.example .env        # opcjonalnie; SMTP można podać w kreatorze
python3 main.py
```

> Zmienne środowiskowe mają prefiks `LOOCKDOOR_` (np. `LOOCKDOOR_PORT`).
> Historyczne nazwy `KV_*` są nadal odczytywane, więc starsza konfiguracja
> nie przestaje działać.

Na pierwszym uruchomieniu w konsoli pojawi się **jednorazowy kod konfiguracji**
(zapisany też w `instance/setup.token`). Otwórz:

```
http://127.0.0.1:8765/
```

1. Kliknij **Rozpocznij konfigurację** i podaj kod z konsoli.
2. Ustaw hasło główne (min. 12 znaków) i dane SMTP.
3. Wpisz 8-cyfrowy kod OTP wysłany na `kuba_kuki1@proton.me`.
4. Utwórz pierwszy sejf i zaimportuj pliki.

Kod konfiguracji jest jednorazowy i jest usuwany po zakończeniu kreatora.
Nie publikuj go i nie wysyłaj nikomu.

Zatrzymanie serwera: `Ctrl+C`.

---

## Instalacja na Androidzie / Termux

### Wariant A — proot Alpine (testowany)

Ten wariant był używany podczas tworzenia i testowania aplikacji.

```sh
pkg update && pkg upgrade
pkg install proot-distro
proot-distro install alpine
proot-distro login alpine

apk update
apk add python3 py3-pip py3-cryptography py3-argon2-cffi \
        py3-flask py3-waitress py3-dotenv py3-pytest
```

Następnie skopiuj projekt do katalogu widocznego w proot (np. `/root/loockdoor`)
i uruchom:

```sh
cd /root/loockdoor
python3 main.py
```

W przeglądarce Androida otwórz `http://127.0.0.1:8765/`. Serwer działa w proot,
ale port lokalny jest współdzielony z systemem Android.

### Wariant B — natywny Termux

```sh
pkg update && pkg upgrade
pkg install python rust clang libffi openssl
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
cd loockdoor
python3 main.py
```

Jeśli instalacja `cryptography` lub `argon2-cffi` próbuje kompilować z źródeł,
upewnij się, że masz `rust`, `clang` i `libffi-dev` (w Termux: `libffi`).
Na wolniejszych telefonach pierwsze logowanie Argon2id może potrwać kilka sekund
— to zamierzone.

### Komputer (Linux/macOS/Windows)

```sh
python3 -m venv .venv
. .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

---

## Konfiguracja SMTP (wysyłka OTP)

Konta Proton Mail w planie darmowym **nie udostępniają standardowego SMTP z
uwierzytelnianiem**. Odbiorcą kodów pozostaje `kuba_kuki1@proton.me`, ale
nadawcą może być inny dostawca SMTP:

- **Gmail:** włącz weryfikację dwuetapową i utwórz **hasło aplikacji**.
  Użyj `smtp.gmail.com`, port `587`, `starttls`, pełny adres Gmail jako
  `LOOCKDOOR_SMTP_USER` / `LOOCKDOOR_SMTP_FROM` oraz hasło aplikacji jako `LOOCKDOOR_SMTP_PASSWORD`.
- **Inny dostawca transakcyjny** (np. Mailgun, Brevo, SMTP2GO): użyj danych
  SMTP z panelu, portu 587 i `starttls` (lub 465 i `ssl`).
- **Proton Mail Bridge** (płatny plan): uruchom Bridge lokalnie i skonfiguruj
  SMTP zgodnie z jego instrukcją. Adres odbiorcy nadal ustaw na
  `kuba_kuki1@proton.me`.

Dane SMTP można wpisać w kreatorze przy pierwszym uruchomieniu. Zostaną zapisane
w `instance/smtp.env` z uprawnieniami `0600`. Można je też podać w `.env` lub
zmiennych środowiskowych — **nigdy nie commituj `.env`**.

Test połączenia SMTP jest dostępny w **Ustawienia → SMTP → Testuj połączenie**.
Aplikacja nie loguje hasła SMTP ani treści wiadomości.

> Uwaga: wysyłka OTP oznacza, że dostawca SMTP oraz pośrednicy pocztowi widzą
> metadane wiadomości (adresy, temat, czas). Nie zawierają one jednak hasła
> głównego ani kluczy.

---

## Codzienne użycie

- **Sejfy:** zakładka *Sejfy* → utwórz nowy sejf. Każdy sejf ma osobny klucz.
- **Import:** przeciągnij pliki na stronę sejfu lub wybierz je przyciskiem.
  Obsługiwane są dowolne rozszerzenia, wiele plików i foldery (jeśli przeglądarka
  przekazuje ścieżki względne).
- **Eksport:** pobierz pojedynczy plik lub cały folder jako ZIP. Plik jest
  odszyfrowywany strumieniowo i weryfikowany przed wysłaniem.
- **Kosz:** usunięcie przenosi element do kosza. Trwałe usunięcie lub opróżnienie
  kosza usuwa zaszyfrowane bloby.
- **Blokada:** *Zablokuj* w panelu lub automat po 5 minutach bezczynności.
  Po blokadzie klucze są usuwane z pamięci serwera. Ponowne wejście wymaga hasła,
  a po blokadzie ręcznej — także nowego OTP.
- **Ustawienia:** czas automatycznej blokady (zapisywany trwale), SMTP, zmiana hasła głównego.
- **Historia:** lokalny dziennik zdarzeń (logowania, importy, eksporty, kopie,
  blokady, błędy integralności). Bez haseł, OTP, kluczy i nazw plików.

### Kopie zapasowe

1. Wejdź w **Kopie zapasowe**.
2. Wybierz sejfy, ustaw hasło kopii (min. 12 znaków) i utwórz kopię.
3. Aplikacja najpierw zapisuje kopię, potem ją weryfikuje; dopiero po sukcesie
   pokazuje ją jako poprawną.
4. Plik `.kvb` możesz pobrać i przenieść na pendrive / dysk.
5. Przywracanie: wgraj `.kvb`, podaj hasło kopii; sejfy zostaną odtworzone pod
   nowymi identyfikatorami i unikalnymi nazwami.

Kopia zawiera zaszyfrowane bloki, zaszyfrowane metadane i klucze sejfów
opakowane kluczem wyprowadzonym z hasła kopii. **Bez hasła kopii nie da się jej
odtworzyć.** Hasło kopii jest niezależne od hasła głównego — zapisz je w
menedżerze haseł.

---

## Bezpieczeństwo — jak to działa

### Format pliku

Każdy plik jest szyfrowany osobno. Format ma uwierzytelniony nagłówek:

```
"KUBV" | wersja (1 B) | suite (1 B) | chunk_size (4 B) |
nonce_seed (8 B) | file_id (16 B)
```

Dane są dzielone na fragmenty. Każdy rekord ma nagłówek `ct_len` + `flags`,
a nonce powstaje z `nonce_seed` i numeru rekordu. AES-256-GCM uwierzytelnia
nagłówek, kontekst i nagłówek rekordu (AAD), więc zmiana bajtu, podmiana
fragmentu, obcięcie lub dopisanie danych kończy się błędem integralności.
Ostatni rekord jest uwierzytelnionym znacznikiem końca — pozwala wykryć
obcięcie pliku.

Identyfikatory formatu (`KUBV` dla plików, `KVBK` dla kopii) oraz wewnętrzne
konteksty HKDF zachowały historyczne nazwy. Dzięki temu dane zapisane przed
zmianą nazwy projektu pozostają czytelne.

### Hierarchia kluczy

```
hasło główne
   └─ Argon2id → KEK
        └─ odszyfrowuje keyring (32 B) z master.json
             ├─ opakowuje klucze sejfów (vault.json)
             └─ wyprowadza klucze metadanych, plików i kopii (HKDF-SHA256)
```

- Hasło główne **nie jest przechowywane**; w `master.json` jest tylko sól,
  parametry Argon2id, zaszyfrowany keyring i token weryfikujący hasło.
- Zmiana hasła przepisuje wyłącznie `master.json`; pliki nie są ponownie
  szyfrowane.
- Klucz każdego sejfu jest losowy i niezależny. Zablokowanie sejfu usuwa jego
  klucz z pamięci.
- Klucze nie trafiają do ciasteczek, bazy SQLite ani plików konfiguracyjnych.

### Logowanie i sesje

- Hasło główne ma min. 12 znaków; sprawdzane są typowe słabe wzorce.
- OTP: 8 cyfr z `secrets`, ważność 5 minut, jednorazowość, limit prób,
  unieważnianie poprzedniego kodu i limity wysyłek (cooldown + limit godzinowy).
- Kody OTP są przechowywane wyłącznie jako hash Argon2id.
- Sesje są przechowywane po stronie serwera; ciasteczko zawiera tylko losowy
  identyfikator (`HttpOnly`, `SameSite=Strict`).
- Formularze mają tokeny CSRF; po pełnym logowaniu identyfikator sesji jest
  rotowany.
- Serwer nasłuchuje wyłącznie na `127.0.0.1`. Nagłówki bezpieczeństwa obejmują
  CSP, `X-Frame-Options: DENY`, `nosniff` i `Cache-Control: no-store`.

### Ochrona danych i błędów

- Nazwy plików/folderów są tylko w zaszyfrowanym `metadata.enc`; bloby mają
  losowe nazwy `*.enc`.
- Walidacja nazw odrzuca separatory ścieżek, znaki sterujące, `..` i zbyt długie
  nazwy. Identyfikatory sejfów/blobów są sprawdzane jako 32 znaki hex.
- Zapis zaszyfrowanych plików jest atomowy (plik tymczasowy + `fsync` + rename),
  więc przerwanie nie zostawia częściowo widocznego pliku docelowego.
- Błędy widoczne dla użytkownika są ogólne; szczegóły techniczne trafiają tylko
  do lokalnego logu bez sekretów.
- Jedna instancja aplikacji na katalog danych jest wymuszana przez `flock`.

### Dziennik zdarzeń

Audyt zapisuje wyłącznie zdarzenia i dozwolone metadane (np. typ, rozmiar,
liczbę plików, identyfikator sejfu). Sanityzacja odrzuca wartości zawierające
słowa kluczowe związane z hasłami, ścieżkami, SMTP i nazwami. Nie są zapisywane:
hasła, OTP, klucze, treść plików, adresy e-mail, konfiguracja SMTP.

---

## Struktura projektu

```
loockdoor/
├── main.py                  # uruchomienie Waitress, blokada instancji, banner
├── config.py                # konfiguracja, ścieżki, SMTP, limity
├── requirements.txt
├── requirements-dev.txt
├── .env.example
├── run.sh
├── core/
│   ├── encryption.py        # AES-256-GCM, format strumieniowy, HKDF
│   ├── key_manager.py       # Argon2id, keyring, opakowywanie kluczy
│   ├── authentication.py    # setup, logowanie, OTP, blokady, zmiana hasła
│   ├── session.py           # sesje serwerowe, CSRF, auto-lock
│   ├── otp.py               # generowanie i weryfikacja OTP, limity
│   ├── vault_manager.py     # sejfy, zaszyfrowane metadane, drzewo plików
│   ├── file_manager.py      # import/eksport strumieniowy, ZIP, integralność
│   ├── backup_manager.py    # szyfrowane kopie, weryfikacja, przywracanie
│   └── security.py          # walidacja nazw/ścieżek, zapis atomowy, temp
├── database/
│   ├── models.py            # schemat SQLite
│   └── database.py          # warstwa dostępu do bazy
├── email/
│   ├── __init__.py          # most do biblioteki standardowej (smtplib)
│   ├── smtp_client.py       # wysyłka OTP przez SMTP
│   └── templates.py         # polskie szablony wiadomości
├── interface/
│   ├── app.py               # trasy Flask, CSRF, nagłówki, obsługa błędów
│   ├── templates/           # widoki (Jinja2)
│   └── static/              # CSS i JS, bez zewnętrznych CDN
├── logs/audit.py            # sanityzowany dziennik zdarzeń
├── tests/                   # testy pytest
└── instance/                # dane użytkownika (poza git)
    ├── master.json          # sól + zaszyfrowany keyring
    ├── loockdoor.db         # audyt, OTP, limity, rejestr kopii
    ├── secret.key           # klucz podpisu ciasteczek
    ├── smtp.env             # dane SMTP (0600)
    ├── vaults/              # zaszyfrowane sejfy
    ├── backups/             # kopie .kvb
    ├── tmp/                 # krótkotrwałe pliki tymczasowe
    ├── logs/                # log techniczny
    └── app.lock             # blokada jednej instancji
```

---

## Testy

```sh
/usr/bin/python3 -m pytest -q
# lub, jeśli python3 jest w PATH:
python3 -m pytest -q
```

Zakres testów (70 testów):

- roundtrip szyfrowania dla różnych rozmiarów, unikalność nonce,
- wykrywanie złego klucza, modyfikacji, obcięcia i dopisania danych,
- poprawność Argon2id, opakowywanie kluczy sejfów, zmiana hasła,
- OTP: format, wygaśnięcie, jednorazowość, limity prób, cooldown, limit godzinowy,
- sejfy: izolacja kluczy, zaszyfrowane nazwy, foldery, rename/move, kosz,
  wyszukiwanie, path traversal,
- import/eksport dużych plików w fragmentach (bez ładowania całości do RAM),
- kopie: szyfrowanie, zła hasło, korupcja, przywracanie do nowego środowiska,
- WWW: setup token, logowanie, złe hasło i lockout, OTP, CSRF, auto-lock,
  nagłówki bezpieczeństwa, brak wycieku nazw/treści do audytu i na dysk.

Testy używają obniżonych parametrów Argon2id wyłącznie w środowisku testowym.

---

## Ograniczenia Androida i model zagrożeń

Aplikacja jest zaprojektowana jako lokalny sejf, ale nie jest niezniszczalna:

- **Pamięć flash nie podlega bezpiecznemu wymazaniu.** Usunięcie pliku nie
  gwarantuje fizycznego nadpisania komórek; kopie mogą pozostać w wolnej
  przestrzeni lub w backupach systemowych. Nie przechowuj tu danych, których
  ujawnienie po fizycznym przejęciu urządzenia byłoby katastrofalne.
- **Pliki tymczasowe uploadu** mogą przez krótki czas istnieć w `instance/tmp`
  w postaci jawnej (spooling dużych żądań). Są czyszczone po przetworzeniu i
  okresowo przez wątek porządkowy, ale awaria zasilania może je pozostawić.
  Używaj urządzenia z szyfrowaniem pamięci i bez roota.
- **Klucze w pamięci** są czyszczone best-effort. Python i system mogą
  pozostawić kopie w pamięci, swapie lub zrzutach; nie ma gwarancji sprzętowego
  bezpiecznego enclave.
- **Brak Android Keystore / sprzętowego klucza.** Klucze są chronione hasłem i
  Argon2id, a nie sprzętowym modułem.
- **Localhost nie jest granicą sieciową.** Inne aplikacje na tym samym urządzeniu
  (lub `adb`) mogą próbować połączyć się z `127.0.0.1:8765`. Serwer wymaga
  logowania, ale nie zakładaj, że port jest niewidoczny.
- **SMTP opuszcza urządzenie.** Kod OTP jest wysyłany przez zewnętrzny serwer
  pocztowy; dostawca widzi metadane wiadomości.
- **Brak ochrony przed zrzutem ekranu / keyloggerem.** Złośliwe oprogramowanie
  z uprawnieniami może przechwycić hasło lub ekran.
- **Kopie zapasowe są tak silne jak hasło kopii.** Zapomniane hasło = brak
  możliwości odzyskania.
- **Nie ma odzyskiwania hasła głównego.** To celowe: brak backdoora.

Zalecenia: silne, unikalne hasło główne w menedżerze haseł, osobne hasło do
kopii, regularne kopie na nośniku offline, aktualny Android, brak roota i
unikanie instalowania nieznanych aplikacji z dostępem do sieci.

---

## Rozwiązywanie problemów

| Objaw | Co zrobić |
| --- | --- |
| `Address already in use` | Inna instancja działa lub port jest zajęty. Zamknij ją lub zmień `LOOCKDOOR_PORT`. |
| `loockdoor już działa...` | Usuń `instance/app.lock` tylko jeśli masz pewność, że żaden proces nie działa. |
| Brak kodu konfiguracji | Odczytaj `instance/setup.token` lub uruchom ponownie — token jest generowany przy pierwszym starcie. |
| OTP nie przychodzi | Sprawdź SMTP w Ustawieniach, folder spam, hasło aplikacji Gmail, limit wysyłek. |
| `Nieprawidłowe hasło` mimo dobrego hasła | Sprawdź układ klawiatury, spacje na końcu, Caps Lock. Po 5 próbach obowiązuje blokada. |
| `Weryfikacja integralności nie powiodła się` | Plik lub kopia są uszkodzone. Przywróć z kopii zapasowej; nie ignoruj błędu. |
| Aplikacja wolno się loguje | Argon2id jest celowo kosztowny. Zmniejsz `LOOCKDOOR_ARGON2_*` tylko świadomie. |
| Chcę przenieść dane | Skopiuj cały katalog `instance/` (z uprawnieniami 0600/0700) albo użyj kopii `.kvb`. |

---

## Licencja i odpowiedzialność

Projekt edukacyjno-użytkowy. Zanim powierzysz mu ważne dane, przeczytaj sekcję
ograniczeń, przetestuj przywracanie kopii i zadbaj o backup. Autor nie ponosi
odpowiedzialności za utratę danych wynikającą z zapomnianego hasła, uszkodzenia
urządzenia lub błędnej konfiguracji.
