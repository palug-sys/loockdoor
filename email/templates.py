"""Szablony wiadomości e-mail loockdoor (bez danych dostępowych)."""

from __future__ import annotations

from html import escape

SUBJECT = "loockdoor — kod weryfikacyjny"


def render_text(code: str, ttl_minutes: int) -> str:
    return (
        "loockdoor\n"
        "==========\n\n"
        f"Twój jednorazowy kod weryfikacyjny: {code}\n\n"
        f"Kod jest ważny {ttl_minutes} min. Może zostać użyty tylko raz.\n\n"
        "Jeżeli to nie Ty próbujesz otworzyć sejf, zignoruj tę wiadomość.\n"
        "Nigdy nie przekazuj tego kodu innym osobom.\n\n"
        "— loockdoor, lokalny sejf na Twoim urządzeniu\n"
    )


def render_html(code: str, ttl_minutes: int) -> str:
    safe_code = escape(code)
    return f"""<!doctype html>
<html lang="pl">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#0b0d10;color:#e8edf5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#0b0d10;padding:28px 12px;">
    <tr><td align="center">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;background:#12161d;border:1px solid #222a36;border-radius:18px;overflow:hidden;">
        <tr><td style="padding:26px 28px 10px;">
          <div style="font-size:12px;letter-spacing:3px;color:#6ea8ff;font-weight:700;">loockdoor</div>
          <div style="font-size:22px;font-weight:700;margin-top:10px;color:#f4f7fb;">Kod weryfikacyjny</div>
        </td></tr>
        <tr><td style="padding:10px 28px 4px;">
          <p style="margin:0 0 18px;color:#aab4c3;font-size:14px;line-height:1.6;">
            Aby dokończyć logowanie do lokalnego sejfu, wpisz poniższy kod.
          </p>
          <div style="background:#0a0e14;border:1px solid #2a3647;border-radius:14px;padding:18px;text-align:center;">
            <div style="font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:34px;letter-spacing:9px;color:#7db4ff;font-weight:700;">{safe_code}</div>
          </div>
          <p style="margin:18px 0 0;color:#aab4c3;font-size:13px;line-height:1.6;">
            Kod jest ważny <strong style="color:#f4f7fb;">{ttl_minutes} min</strong> i można go użyć tylko raz.
          </p>
        </td></tr>
        <tr><td style="padding:20px 28px 28px;">
          <div style="border-top:1px solid #222a36;padding-top:16px;color:#778294;font-size:12px;line-height:1.6;">
            Jeżeli to nie Ty próbujesz otworzyć sejf, zignoruj tę wiadomość.<br>
            Nigdy nie przekazuj kodu innym osobom.
          </div>
        </td></tr>
      </table>
      <div style="color:#4f5a6b;font-size:11px;margin-top:14px;">Lokalny, szyfrowany sejf. Bez telemetrii.</div>
    </td></tr>
  </table>
</body>
</html>"""
