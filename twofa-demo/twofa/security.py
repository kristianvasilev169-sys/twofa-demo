"""
Криптографски помощни функции:
  * хеширане на пароли със scrypt (RFC 7914) — hashlib.scrypt;
  * криптиране на TOTP ключовете в базата с Fernet (AES-128-CBC + HMAC-SHA256)
    от библиотеката `cryptography`;
  * генериране и проверка на резервни кодове (HMAC-SHA256 с таен „пипер“);
  * CSRF токени.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from cryptography.fernet import Fernet, InvalidToken

# ---------------------------------------------------------------- пароли ---
# OWASP Password Storage Cheat Sheet: scrypt N=2^17, r=8, p=1 (128 MiB)
SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN = 17, 8, 1, 32


def _scrypt(password: str, salt: bytes, log_n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** log_n, r=r, p=p,
                          maxmem=256 * 1024 * 1024, dklen=SCRYPT_DKLEN)


def hash_password(password: str, log_n: int = SCRYPT_LOG_N) -> str:
    """Връща низ 'scrypt$<logN>$<r>$<p>$<сол>$<хеш>' (base64). Солта е 128 бита."""
    salt = secrets.token_bytes(16)
    dk = _scrypt(password, salt, log_n, SCRYPT_R, SCRYPT_P)
    b64 = lambda b: base64.b64encode(b).decode("ascii")
    return f"scrypt${log_n}${SCRYPT_R}${SCRYPT_P}${b64(salt)}${b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, log_n, r, p, salt_b64, dk_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(dk_b64)
        actual = _scrypt(password, salt, int(log_n), int(r), int(p))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def needs_rehash(stored: str, log_n: int = SCRYPT_LOG_N) -> bool:
    """Ако цената е увеличена в конфигурацията, хешът се обновява при следващ вход."""
    try:
        return int(stored.split("$")[1]) < log_n
    except (IndexError, ValueError):
        return True


# ------------------------------------------- криптиране на TOTP ключовете ---
class SecretBox:
    """Обвивка около Fernet: ключът за криптиране е извън базата данни
    (променлива на средата или файл в instance/), така че изтичане само
    на базата не разкрива TOTP ключовете."""

    def __init__(self, key: bytes):
        self._f = Fernet(key)

    @staticmethod
    def generate_key() -> bytes:
        return Fernet.generate_key()

    def encrypt(self, data: bytes) -> str:
        return self._f.encrypt(data).decode("ascii")

    def decrypt(self, token: str) -> bytes:
        try:
            return self._f.decrypt(token.encode("ascii"))
        except InvalidToken as exc:
            raise ValueError("Невалиден или подправен криптиран ключ") from exc


# ------------------------------------------------------- резервни кодове ---
_BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # без 0/O, 1/I


def generate_backup_codes(count: int = 10, length: int = 10) -> list[str]:
    """10 кода по 10 символа от 32-символна азбука = 50 бита ентропия всеки."""
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(length))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def normalize_backup_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


def hash_backup_code(code: str, pepper: bytes) -> str:
    """Кодовете имат висока ентропия, затова е достатъчен бърз ключов хеш
    (HMAC-SHA256); пиперът се пази извън базата."""
    return hmac.new(pepper, normalize_backup_code(code).encode(), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------ CSRF ---
def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def csrf_valid(expected: str | None, received: str | None) -> bool:
    return bool(expected and received) and hmac.compare_digest(expected, received)
