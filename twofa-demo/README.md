# 2FA Demo — вход с парола + TOTP (RFC 6238)

Курсов проект по „Криптографски методи за защита на информацията“, тема 3: двуфакторна автентификация.

## Какво прави
* Регистрация и вход с парола (scrypt, N=2^17, r=8, p=1, 128-битова сол).
* Задължително активиране на TOTP: QR код (библиотека qrcode, генерира се локално) (`otpauth://` URI) за Google Authenticator, Microsoft Authenticator, Aegis, FreeOTP и др.
* Собствена реализация на HOTP (RFC 4226) и TOTP (RFC 6238), проверена с официалните тестови вектори.
* TOTP ключовете се пазят криптирани (Fernet: AES-128-CBC + HMAC-SHA256).
* 10 еднократни резервни кода (пазят се като HMAC-SHA256).
* Защити: anti-replay (всяка стъпка T се приема веднъж), ограничение на опитите (5 на пред-сесия, заключване 15 мин. на всеки 10 поредни грешки, блокиране след 100 — NIST SP 800-63B-4), CSRF токени, подновяване на сесията при смяна на нивото, HttpOnly/SameSite бисквитки, CSP, таймаути 1 ч./24 ч.

## Стартиране
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
flask --app twofa run            # http://127.0.0.1:5000
```
При първо стартиране в `instance/` се създават `secret_key`, `enc.key`, `pepper.key` и базата `twofa.sqlite3`.
В продукция ключовете се подават чрез `TWOFA_SECRET_KEY`, `TWOFA_ENC_KEY`, `TWOFA_PEPPER`, а приложението работи зад HTTPS с `TWOFA_COOKIE_SECURE=1`.

## Тестове
```bash
python -m pytest -q
```

## Автентикатор без телефон
```bash
python tools/authenticator.py "otpauth://totp/...secret=..."
```

## Администриране
```bash
flask --app twofa unlock-user ivan.petrov
```

## Структура
```
twofa/__init__.py   маршрути, сесии, ограничения; QR код чрез библиотеката qrcode
twofa/totp.py       HOTP/TOTP, Base32, otpauth URI
twofa/security.py   scrypt, Fernet, резервни кодове, CSRF
twofa/db.py         SQLite схема
tests/              39 теста (RFC вектори + интеграционни)
```
