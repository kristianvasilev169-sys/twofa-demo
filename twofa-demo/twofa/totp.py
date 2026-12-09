"""
HOTP (RFC 4226) и TOTP (RFC 6238) — собствена реализация върху стандартната
библиотека на Python (hmac, hashlib, base64, secrets).

Функциите тук не зависят от Flask и могат да се тестват самостоятелно
с тестовите вектори от RFC 4226, Приложение D, и RFC 6238, Приложение B.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

_ALGORITHMS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


# --------------------------------------------------------------------------
# Генериране и кодиране на споделения таен ключ
# --------------------------------------------------------------------------
def generate_secret(num_bytes: int = 20) -> bytes:
    """160-битов ключ от криптографски сигурен ГСЧ (RFC 4226, R6: >= 128 бита,
    препоръчително 160 бита; NIST SP 800-63B-4: >= 112 бита)."""
    if num_bytes < 16:
        raise ValueError("Ключът трябва да е поне 128 бита")
    return secrets.token_bytes(num_bytes)


def b32encode(secret: bytes) -> str:
    """Base32 (RFC 4648) без '=' — форматът, който очакват приложенията-автентикатори."""
    return base64.b32encode(secret).decode("ascii").rstrip("=")


def b32decode(text: str) -> bytes:
    text = text.strip().replace(" ", "").upper()
    text += "=" * (-len(text) % 8)
    return base64.b32decode(text)


# --------------------------------------------------------------------------
# HOTP — RFC 4226
# --------------------------------------------------------------------------
def dynamic_truncate(digest: bytes) -> int:
    """Динамично отрязване (RFC 4226, т. 5.3): младшите 4 бита на последния байт
    дават отместване; взимат се 4 байта от него, а старшият бит се нулира
    (31-битово число без знак)."""
    offset = digest[-1] & 0x0F
    return struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF


def hotp(key: bytes, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    """HOTP(K, C) = Truncate(HMAC-SHA-1(K, C)) mod 10^Digit."""
    if not 6 <= digits <= 10:
        raise ValueError("digits трябва да е между 6 и 10")
    msg = struct.pack(">Q", counter)                    # 8-байтов брояч, big-endian
    digest = hmac.new(key, msg, _ALGORITHMS[algorithm]).digest()
    code = dynamic_truncate(digest) % (10 ** digits)
    return str(code).zfill(digits)


# --------------------------------------------------------------------------
# TOTP — RFC 6238
# --------------------------------------------------------------------------
def time_step(unix_time: float, step: int = 30, t0: int = 0) -> int:
    """T = floor((CurrentUnixTime - T0) / X)."""
    return int((unix_time - t0) // step)


def totp(key: bytes, unix_time: float | None = None, step: int = 30, t0: int = 0,
         digits: int = 6, algorithm: str = "SHA1") -> str:
    if unix_time is None:
        unix_time = time.time()
    return hotp(key, time_step(unix_time, step, t0), digits, algorithm)


def verify_totp(key: bytes, code: str, *, last_used_step: int = -1,
                unix_time: float | None = None, step: int = 30, t0: int = 0,
                digits: int = 6, algorithm: str = "SHA1",
                window_back: int = 1, window_forward: int = 1) -> int | None:
    """Проверява кода в прозорец [T - window_back, T + window_forward].

    Връща номера на стъпката T', при която кодът съвпада, или None.
    Стъпки <= last_used_step се отхвърлят — така един и същ код не може
    да се използва повторно (RFC 6238, т. 5.2; NIST SP 800-63B-4, т. 3.1.4.2).
    Сравнението е с постоянно време (hmac.compare_digest)."""
    code = (code or "").strip().replace(" ", "")
    if len(code) != digits or not code.isdigit():
        return None
    if unix_time is None:
        unix_time = time.time()
    current = time_step(unix_time, step, t0)
    match = None
    # Обхождаме всички стъпки, без да прекъсваме при първо съвпадение,
    # за да не зависи времето за отговор от позицията на съвпадението.
    for t in range(current - window_back, current + window_forward + 1):
        if t < 0:
            continue
        candidate = hotp(key, t, digits, algorithm)
        if hmac.compare_digest(candidate, code) and t > last_used_step:
            match = t
    return match


# --------------------------------------------------------------------------
# otpauth:// URI (Google Authenticator Key URI Format)
# --------------------------------------------------------------------------
def provisioning_uri(secret: bytes, account: str, issuer: str, *, digits: int = 6,
                     period: int = 30, algorithm: str = "SHA1") -> str:
    """otpauth://totp/ISSUER:ACCOUNT?secret=...&issuer=...&algorithm=...&digits=...&period=..."""
    label = quote(f"{issuer}:{account}", safe="@:")
    params = urlencode({
        "secret": b32encode(secret),
        "issuer": issuer,
        "algorithm": algorithm,
        "digits": digits,
        "period": period,
    }, quote_via=quote)
    return f"otpauth://totp/{label}?{params}"
