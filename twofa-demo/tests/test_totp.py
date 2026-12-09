"""Тестове с официалните тестови вектори от RFC 4226 (Прил. D) и RFC 6238 (Прил. B)."""
import pytest

from twofa import totp

SEED20 = b"12345678901234567890"
SEED32 = b"12345678901234567890123456789012"
SEED64 = b"1234567890123456789012345678901234567890123456789012345678901234"

RFC4226 = ["755224", "287082", "359152", "969429", "338314",
           "254676", "287922", "162583", "399871", "520489"]

RFC6238 = [  # (време, SHA1, SHA256, SHA512)
    (59,          "94287082", "46119246", "90693936"),
    (1111111109,  "07081804", "68084774", "25091201"),
    (1111111111,  "14050471", "67062674", "99943326"),
    (1234567890,  "89005924", "91819424", "93441116"),
    (2000000000,  "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]


@pytest.mark.parametrize("counter,expected", list(enumerate(RFC4226)))
def test_hotp_rfc4226(counter, expected):
    assert totp.hotp(SEED20, counter) == expected


@pytest.mark.parametrize("t,sha1,sha256,sha512", RFC6238)
def test_totp_rfc6238(t, sha1, sha256, sha512):
    assert totp.totp(SEED20, t, digits=8, algorithm="SHA1") == sha1
    assert totp.totp(SEED32, t, digits=8, algorithm="SHA256") == sha256
    assert totp.totp(SEED64, t, digits=8, algorithm="SHA512") == sha512


def test_dynamic_truncation_example_rfc4226_section_5_4():
    # Примерът от RFC 4226, т. 5.4: HMAC = 1f8698690e02ca16618550ef7f19da8e945b555a
    digest = bytes.fromhex("1f8698690e02ca16618550ef7f19da8e945b555a")
    assert totp.dynamic_truncate(digest) == 0x50ef7f19 == 1357872921
    assert totp.dynamic_truncate(digest) % 10**6 == 872921


def test_base32_roundtrip():
    key = totp.generate_secret()
    assert len(key) == 20
    assert totp.b32decode(totp.b32encode(key)) == key
    assert "=" not in totp.b32encode(key)


def test_window_and_replay():
    key, t = totp.generate_secret(), 1_700_000_000
    step = totp.time_step(t)
    prev, cur, nxt = (totp.hotp(key, step + d) for d in (-1, 0, 1))
    assert totp.verify_totp(key, cur, unix_time=t) == step
    assert totp.verify_totp(key, prev, unix_time=t) == step - 1      # закъснение до 30 s
    assert totp.verify_totp(key, nxt, unix_time=t) == step + 1       # часовник напред
    assert totp.verify_totp(key, totp.hotp(key, step - 2), unix_time=t) is None
    # повторна употреба на вече приета стъпка се отхвърля
    assert totp.verify_totp(key, cur, unix_time=t, last_used_step=step) is None
    assert totp.verify_totp(key, prev, unix_time=t, last_used_step=step) is None


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "abcdef", "12 34 5x", None])
def test_rejects_malformed(bad):
    assert totp.verify_totp(SEED20, bad, unix_time=59) is None


def test_provisioning_uri():
    uri = totp.provisioning_uri(SEED20, "ivan@example.com", "2FA Demo")
    assert uri.startswith("otpauth://totp/2FA%20Demo:ivan@example.com?")
    assert "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" in uri
    assert "issuer=2FA%20Demo" in uri and "period=30" in uri and "digits=6" in uri
