"""Интеграционни тестове на целия поток с тестовия клиент на Flask и „замразен“ часовник."""
import re

import pytest

from twofa import create_app, totp
from twofa.db import get_db
from twofa.security import SecretBox


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def env(tmp_path):
    clock = Clock()
    app = create_app({
        "TESTING": True,
        "DATABASE": str(tmp_path / "test.sqlite3"),
        "SCRYPT_LOG_N": 10,          # по-ниска цена само за тестовете
        "CLOCK": clock,
    })
    return app, app.test_client(), clock


def csrf(client, path):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def register_and_enroll(app, client, clock, username="ivan", password="correct horse battery"):
    r = client.post("/register", data={"csrf": csrf(client, "/register"), "username": username,
                                       "password": password, "confirm": password})
    assert r.status_code == 302 and r.headers["Location"].endswith("/setup-2fa")
    page = client.get("/setup-2fa").get_data(as_text=True)
    secret_b32 = re.search(r'<code class="secret">([A-Z2-7 ]+)</code>', page).group(1).replace(" ", "")
    key = totp.b32decode(secret_b32)
    token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    r = client.post("/setup-2fa", data={"csrf": token, "code": totp.totp(key, clock())})
    html = r.get_data(as_text=True)
    assert "Резервни кодове" in html
    codes = re.findall(r"<code>([A-Z2-9]{5}-[A-Z2-9]{5})</code>", html)
    assert len(codes) == 10
    client.post("/logout", data={"csrf": csrf(client, "/dashboard")})
    return key, codes


def login_password(client, username="ivan", password="correct horse battery"):
    return client.post("/login", data={"csrf": csrf(client, "/login"),
                                       "username": username, "password": password})


def test_full_flow(env):
    app, client, clock = env
    key, codes = register_and_enroll(app, client, clock)

    # 1-ви фактор сам по себе си не дава достъп
    r = login_password(client)
    assert r.headers["Location"].endswith("/login/2fa")
    assert client.get("/dashboard").status_code == 302

    clock.t += 60                                    # следваща стъпка
    code = totp.totp(key, clock())
    r = client.post("/login/2fa", data={"csrf": csrf(client, "/login/2fa"), "code": code})
    assert r.headers["Location"].endswith("/dashboard")
    assert "Добре дошли, ivan" in client.get("/dashboard").get_data(as_text=True)

    # Повторна употреба (replay) на същия код се отхвърля
    client.post("/logout", data={"csrf": csrf(client, "/dashboard")})
    login_password(client)
    r = client.post("/login/2fa", data={"csrf": csrf(client, "/login/2fa"), "code": code})
    assert r.status_code == 401


def test_wrong_password_and_no_enumeration(env):
    app, client, clock = env
    register_and_enroll(app, client, clock)
    r1 = login_password(client, password="wrong password!")
    r2 = login_password(client, username="nobody")
    assert r1.status_code == r2.status_code == 401
    assert "Грешно потребителско име или парола" in r1.get_data(as_text=True)
    assert "Грешно потребителско име или парола" in r2.get_data(as_text=True)


def test_backup_code_single_use(env):
    app, client, clock = env
    key, codes = register_and_enroll(app, client, clock)
    login_password(client)
    r = client.post("/login/2fa", data={"csrf": csrf(client, "/login/2fa"), "method": "backup",
                                        "code": codes[0].lower()})
    assert r.headers["Location"].endswith("/dashboard")
    client.post("/logout", data={"csrf": csrf(client, "/dashboard")})
    login_password(client)
    r = client.post("/login/2fa", data={"csrf": csrf(client, "/login/2fa"), "method": "backup",
                                        "code": codes[0]})
    assert r.status_code == 401


def test_preauth_attempt_limit_and_lockout(env):
    app, client, clock = env
    key, _ = register_and_enroll(app, client, clock)
    # 5 грешни кода в една пред-сесия → връщане към паролата
    login_password(client)
    for i in range(5):
        r = client.post("/login/2fa", data={"csrf": csrf(client, "/login/2fa"), "code": "000000"})
    assert r.headers["Location"].endswith("/login")
    # още 5 → общо 10 поредни грешки → временно заключване за 15 мин.
    login_password(client)
    for i in range(5):
        client.post("/login/2fa", data={"csrf": csrf(client, "/login/2fa"), "code": "000000"})
    r = login_password(client)
    assert r.status_code == 423
    clock.t += 16 * 60
    r = login_password(client)
    assert r.headers["Location"].endswith("/login/2fa")


def test_hard_lock_after_100(env):
    app, client, clock = env
    register_and_enroll(app, client, clock)
    with app.app_context():
        db = get_db()
        db.execute("UPDATE users SET failed_attempts=99")
        db.commit()
    login_password(client)
    client.post("/login/2fa", data={"csrf": csrf(client, "/login/2fa"), "code": "000000"})
    clock.t += 3600
    r = login_password(client)
    assert r.status_code == 423 and "100 поредни" in r.get_data(as_text=True)


def test_preauth_expires(env):
    app, client, clock = env
    key, _ = register_and_enroll(app, client, clock)
    login_password(client)
    clock.t += 6 * 60
    r = client.get("/login/2fa")
    assert r.headers["Location"].endswith("/login")


def test_csrf_required(env):
    app, client, clock = env
    r = client.post("/login", data={"username": "x", "password": "y"})
    assert r.status_code == 400


def test_secret_encrypted_at_rest(env):
    app, client, clock = env
    key, _ = register_and_enroll(app, client, clock)
    with app.app_context():
        row = get_db().execute("SELECT * FROM users").fetchone()
        assert totp.b32encode(key) not in row["totp_secret_enc"]
        assert key not in row["totp_secret_enc"].encode()
        assert SecretBox(app.config["ENC_KEY"]).decrypt(row["totp_secret_enc"]) == key
        assert row["password_hash"].startswith("scrypt$")
        codes = get_db().execute("SELECT code_hmac FROM backup_codes").fetchall()
        assert len(codes) == 10 and all(len(c[0]) == 64 for c in codes)


def test_security_headers(env):
    app, client, clock = env
    r = client.get("/login")
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "HttpOnly" in r.headers.get("Set-Cookie", "")


def test_session_rotated_after_login(env):
    app, client, clock = env
    key, _ = register_and_enroll(app, client, clock)
    t1 = csrf(client, "/login")
    login_password(client)
    t2 = csrf(client, "/login/2fa")
    clock.t += 30
    client.post("/login/2fa", data={"csrf": t2, "code": totp.totp(key, clock())})
    t3 = csrf(client, "/dashboard")
    assert len({t1, t2, t3}) == 3


def test_reset_device_requires_both_factors(env):
    app, client, clock = env
    key, _ = register_and_enroll(app, client, clock)
    login_password(client)
    clock.t += 30
    client.post("/login/2fa", data={"csrf": csrf(client, "/login/2fa"), "code": totp.totp(key, clock())})
    clock.t += 30
    r = client.post("/security/reset-2fa", data={"csrf": csrf(client, "/dashboard"),
                                                  "password": "wrong", "code": totp.totp(key, clock())})
    assert r.headers["Location"].endswith("/dashboard")
    r = client.post("/security/reset-2fa", data={"csrf": csrf(client, "/dashboard"),
                                                  "password": "correct horse battery",
                                                  "code": totp.totp(key, clock())})
    assert r.headers["Location"].endswith("/setup-2fa")


def test_idle_timeout(env):
    app, client, clock = env
    key, _ = register_and_enroll(app, client, clock)
    login_password(client)
    clock.t += 30
    client.post("/login/2fa", data={"csrf": csrf(client, "/login/2fa"), "code": totp.totp(key, clock())})
    assert client.get("/dashboard").status_code == 200
    clock.t += 61 * 60
    assert client.get("/dashboard").status_code == 302


def test_qr_code_rendered(env):
    """Страницата за активиране съдържа QR кода като вграден SVG (библиотека qrcode)."""
    app, client, clock = env
    client.post("/register", data={"csrf": csrf(client, "/register"), "username": "maria",
                                   "password": "dalga parola 123", "confirm": "dalga parola 123"})
    html = client.get("/setup-2fa").get_data(as_text=True)
    svg = re.search(r'<div class="qr">(.*?)</div>', html, re.S).group(1)
    assert svg.lstrip().startswith("<svg") and "<path" in svg and "</svg>" in svg
    assert "style=" not in svg          # без inline стилове — съвместимо с CSP
