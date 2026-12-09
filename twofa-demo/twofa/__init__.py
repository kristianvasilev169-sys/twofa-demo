"""
Примерно уеб приложение с двуфакторна автентификация:
  фактор 1 — парола (нещо, което потребителят знае),
  фактор 2 — TOTP код от приложение-автентикатор (нещо, което потребителят притежава).

Стартиране:  flask --app twofa run
"""
from __future__ import annotations

import os
import secrets
import time
from collections import defaultdict, deque
from functools import wraps
from pathlib import Path

import click
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from markupsafe import Markup

import qrcode
from qrcode.image.svg import SvgPathFillImage

from . import totp
from .db import close_db, get_db, init_db, log_event
from .security import (SecretBox, csrf_valid, generate_backup_codes, hash_backup_code,
                       hash_password, needs_rehash, new_csrf_token, verify_password)

ISSUER = "2FA Demo"

# Ограничения (виж раздел 3 на документацията)
PREAUTH_TTL = 5 * 60            # сек. за въвеждане на втория фактор след паролата
PREAUTH_MAX_TRIES = 5           # опита за код в рамките на една пред-сесия
LOCK_EVERY = 10                 # временно заключване на всеки 10 поредни грешки
LOCK_SECONDS = 15 * 60
HARD_LOCK_AFTER = 100           # NIST SP 800-63B-4, т. 3.2.2
IDLE_TIMEOUT = 60 * 60          # 1 ч. неактивност (AAL2)
ABSOLUTE_TIMEOUT = 24 * 60 * 60 # 24 ч. общо (AAL2)


class SlidingWindowLimiter:
    """Ограничител в паметта: най-много `limit` събития за `window` секунди на ключ."""

    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now, q = time.monotonic(), self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True


def qr_svg(text: str) -> str:
    """QR код като SVG чрез библиотеката qrcode (python-qrcode, >= 7.4).
    Генерира се локално — тайният ключ не се изпраща към външна услуга."""
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M,
                       border=4, image_factory=SvgPathFillImage)
    qr.add_data(text)
    qr.make(fit=True)                      # най-малката версия, в която се побира
    return qr.make_image().to_string(encoding="unicode")


def _load_or_create(path: Path, factory) -> bytes:
    if path.exists():
        return path.read_bytes().strip()
    value = factory()
    path.write_bytes(value)
    os.chmod(path, 0o600)
    return value


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    inst = Path(app.instance_path)

    app.config.update(
        DATABASE=str(inst / "twofa.sqlite3"),
        SECRET_KEY=os.environ.get("TWOFA_SECRET_KEY") or _load_or_create(
            inst / "secret_key", lambda: secrets.token_hex(32).encode()),
        ENC_KEY=(os.environ.get("TWOFA_ENC_KEY") or "").encode() or _load_or_create(
            inst / "enc.key", SecretBox.generate_key),
        PEPPER=(os.environ.get("TWOFA_PEPPER") or "").encode() or _load_or_create(
            inst / "pepper.key", lambda: secrets.token_hex(32).encode()),
        SCRYPT_LOG_N=17,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("TWOFA_COOKIE_SECURE", "0") == "1",
        SESSION_COOKIE_NAME="twofa_session",
    )
    if test_config:
        app.config.update(test_config)

    box = SecretBox(app.config["ENC_KEY"])
    password_limiter = SlidingWindowLimiter(limit=20, window=5 * 60)
    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()

    # ------------------------------------------------------------ helpers --
    def client_ip() -> str:
        return request.remote_addr or "?"

    def now() -> float:
        return app.config.get("CLOCK", time.time)()

    def find_user(user_id: int):
        return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def start_session(**values) -> None:
        """Нова сесия при всяка смяна на нивото на автентикация (защита от
        фиксиране на сесия): старите данни се изтриват, CSRF токенът се подновява."""
        session.clear()
        session.update(values)
        session["csrf"] = new_csrf_token()

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            uid = session.get("uid")
            t = now()
            if not uid:
                return redirect(url_for("login"))
            if t - session.get("auth_time", 0) > ABSOLUTE_TIMEOUT \
                    or t - session.get("last_seen", 0) > IDLE_TIMEOUT:
                session.clear()
                flash("Моля, влезте в профила си.", "info")
                return redirect(url_for("login"))
            g.user = find_user(uid)
            if g.user is None or g.user["totp_secret_enc"] is None:
                session.clear()
                return redirect(url_for("login"))
            session["last_seen"] = t
            return view(*args, **kwargs)
        return wrapped

    def register_failure(user) -> None:
        """Брои последователните грешки на втория фактор (NIST SP 800-63B-4, т. 3.2.2)."""
        db = get_db()
        fails = user["failed_attempts"] + 1
        locked_until = int(now()) + LOCK_SECONDS if fails % LOCK_EVERY == 0 else user["locked_until"]
        hard = 1 if fails >= HARD_LOCK_AFTER else user["hard_locked"]
        db.execute("UPDATE users SET failed_attempts=?, locked_until=?, hard_locked=? WHERE id=?",
                   (fails, locked_until, hard, user["id"]))
        db.commit()

    def lock_message(user) -> str | None:
        if user["hard_locked"]:
            return "Профилът е блокиран след 100 поредни неуспешни опита. Свържете се с администратор."
        if user["locked_until"] > now():
            mins = int((user["locked_until"] - now()) // 60) + 1
            return f"Твърде много неуспешни опита. Опитайте отново след {mins} мин."
        return None

    @app.before_request
    def check_csrf():
        if "csrf" not in session:
            session["csrf"] = new_csrf_token()
        if request.method == "POST" and not csrf_valid(session.get("csrf"), request.form.get("csrf")):
            abort(400, "Невалиден CSRF токен")

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.template_filter("datetimeformat")
    def datetimeformat(ts):
        if not ts:
            return "—"
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(ts)))

    @app.context_processor
    def inject():
        return {"csrf_token": session.get("csrf", ""), "issuer": ISSUER}

    # ------------------------------------------------------------- routes --
    @app.get("/")
    def index():
        if session.get("uid"):
            return redirect(url_for("dashboard"))
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            confirm = request.form.get("confirm", "")
            error = None
            if not (3 <= len(username) <= 32) or not username.replace("_", "").replace(".", "").isalnum():
                error = "Потребителското име трябва да е 3–32 знака: букви, цифри, „.“ и „_“."
            elif len(password) < 8:
                error = "Паролата трябва да е поне 8 знака (NIST SP 800-63B-4 при MFA)."
            elif len(password) > 128:
                error = "Паролата е твърде дълга (максимум 128 знака)."
            elif password != confirm:
                error = "Паролите не съвпадат."
            if error is None:
                db = get_db()
                try:
                    cur = db.execute(
                        "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                        (username, hash_password(password, app.config["SCRYPT_LOG_N"]), int(now())))
                    db.commit()
                except Exception:
                    error = "Потребителското име е заето."
                else:
                    log_event(cur.lastrowid, "register", client_ip())
                    # След регистрация потребителят е задължен да активира 2FA
                    start_session(enroll_uid=cur.lastrowid, preauth_time=now())
                    return redirect(url_for("setup_2fa"))
            flash(error, "error")
        return render_template("register.html")

    _dummy_hash = hash_password(secrets.token_hex(8), app.config["SCRYPT_LOG_N"])

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if not password_limiter.allow(f"{client_ip()}|{username.lower()}"):
                flash("Твърде много опити за вход. Изчакайте няколко минути.", "error")
                return render_template("login.html"), 429
            user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            # Проверка срещу фиктивен хеш, ако няма такъв потребител —
            # еднакво време за отговор, без изброяване на потребители.
            ok = verify_password(password, user["password_hash"] if user else _dummy_hash)
            if not (user and ok):
                if user:
                    log_event(user["id"], "password_fail", client_ip())
                flash("Грешно потребителско име или парола.", "error")
                return render_template("login.html"), 401
            msg = lock_message(user)
            if msg:
                flash(msg, "error")
                return render_template("login.html"), 423
            if needs_rehash(user["password_hash"], app.config["SCRYPT_LOG_N"]):
                get_db().execute("UPDATE users SET password_hash=? WHERE id=?",
                                 (hash_password(password, app.config["SCRYPT_LOG_N"]), user["id"]))
                get_db().commit()
            log_event(user["id"], "password_ok", client_ip())
            if user["totp_secret_enc"] is None:
                start_session(enroll_uid=user["id"], preauth_time=now())
                return redirect(url_for("setup_2fa"))
            start_session(preauth_uid=user["id"], preauth_time=now(), preauth_tries=0)
            return redirect(url_for("login_2fa"))
        return render_template("login.html")

    @app.route("/login/2fa", methods=["GET", "POST"])
    def login_2fa():
        uid = session.get("preauth_uid")
        if not uid or now() - session.get("preauth_time", 0) > PREAUTH_TTL:
            session.clear()
            flash("Сесията за вход изтече. Въведете отново паролата си.", "info")
            return redirect(url_for("login"))
        user = find_user(uid)
        if request.method == "POST":
            msg = lock_message(user)
            if msg:
                session.clear()
                flash(msg, "error")
                return redirect(url_for("login"))
            db, method = get_db(), request.form.get("method", "totp")
            success = False
            if method == "backup":
                digest = hash_backup_code(request.form.get("code", ""), app.config["PEPPER"])
                row = db.execute("SELECT id FROM backup_codes WHERE user_id=? AND code_hmac=? AND used_at IS NULL",
                                 (uid, digest)).fetchone()
                if row:
                    db.execute("UPDATE backup_codes SET used_at=? WHERE id=?", (int(now()), row["id"]))
                    success = True
            else:
                key = box.decrypt(user["totp_secret_enc"])
                step = totp.verify_totp(key, request.form.get("code", ""),
                                        last_used_step=user["totp_last_step"], unix_time=now())
                if step is not None:
                    db.execute("UPDATE users SET totp_last_step=? WHERE id=?", (step, uid))
                    success = True
            if success:
                db.execute("UPDATE users SET failed_attempts=0, locked_until=0, last_login_at=? WHERE id=?",
                           (int(now()), uid))
                db.commit()
                log_event(uid, "login_ok", client_ip(), "backup_code" if method == "backup" else "totp")
                start_session(uid=uid, auth_time=now(), last_seen=now())
                if method == "backup":
                    left = db.execute("SELECT COUNT(*) FROM backup_codes WHERE user_id=? AND used_at IS NULL",
                                      (uid,)).fetchone()[0]
                    flash(f"Влязохте с резервен код. Остават {left} неизползвани кода.", "info")
                return redirect(url_for("dashboard"))
            register_failure(user)
            log_event(uid, "second_factor_fail", client_ip(), method)
            session["preauth_tries"] = session.get("preauth_tries", 0) + 1
            if session["preauth_tries"] >= PREAUTH_MAX_TRIES:
                session.clear()
                flash("Твърде много грешни кодове. Въведете отново паролата си.", "error")
                return redirect(url_for("login"))
            flash("Невалиден или вече използван код.", "error")
            return render_template("login_2fa.html", user=user, method=method), 401
        return render_template("login_2fa.html", user=user, method="totp")

    @app.route("/setup-2fa", methods=["GET", "POST"])
    def setup_2fa():
        uid = session.get("enroll_uid")
        if not uid or now() - session.get("preauth_time", 0) > 15 * 60:
            session.clear()
            return redirect(url_for("login"))
        user = find_user(uid)
        db = get_db()
        if user["totp_pending_enc"] is None or request.args.get("new") == "1":
            db.execute("UPDATE users SET totp_pending_enc=? WHERE id=?",
                       (box.encrypt(totp.generate_secret()), uid))
            db.commit()
            user = find_user(uid)
        key = box.decrypt(user["totp_pending_enc"])
        if request.method == "POST":
            step = totp.verify_totp(key, request.form.get("code", ""), unix_time=now())
            if step is not None:
                codes = generate_backup_codes()
                db.execute("UPDATE users SET totp_secret_enc=?, totp_pending_enc=NULL, totp_last_step=?, "
                           "failed_attempts=0, last_login_at=? WHERE id=?",
                           (user["totp_pending_enc"], step, int(now()), uid))
                db.execute("DELETE FROM backup_codes WHERE user_id=?", (uid,))
                db.executemany("INSERT INTO backup_codes (user_id, code_hmac) VALUES (?, ?)",
                               [(uid, hash_backup_code(c, app.config["PEPPER"])) for c in codes])
                db.commit()
                log_event(uid, "totp_enabled", client_ip())
                start_session(uid=uid, auth_time=now(), last_seen=now())
                return render_template("backup_codes.html", codes=codes, first_time=True)
            flash("Кодът не съвпада. Проверете часовника на телефона и опитайте пак.", "error")
        uri = totp.provisioning_uri(key, user["username"], ISSUER)
        secret_b32 = totp.b32encode(key)
        grouped = " ".join(secret_b32[i:i + 4] for i in range(0, len(secret_b32), 4))
        return render_template("setup_2fa.html", user=user, qr_svg=Markup(qr_svg(uri)),
                               secret=grouped, uri=uri)

    @app.get("/dashboard")
    @login_required
    def dashboard():
        db = get_db()
        events = db.execute("SELECT * FROM events WHERE user_id=? ORDER BY id DESC LIMIT 12",
                            (g.user["id"],)).fetchall()
        left = db.execute("SELECT COUNT(*) FROM backup_codes WHERE user_id=? AND used_at IS NULL",
                          (g.user["id"],)).fetchone()[0]
        return render_template("dashboard.html", user=g.user, events=events, codes_left=left)

    @app.post("/security/backup-codes")
    @login_required
    def regenerate_codes():
        key = box.decrypt(g.user["totp_secret_enc"])
        step = totp.verify_totp(key, request.form.get("code", ""),
                                last_used_step=g.user["totp_last_step"], unix_time=now())
        if step is None:
            flash("За нови резервни кодове е нужен валиден TOTP код.", "error")
            return redirect(url_for("dashboard"))
        db, uid = get_db(), g.user["id"]
        codes = generate_backup_codes()
        db.execute("UPDATE users SET totp_last_step=? WHERE id=?", (step, uid))
        db.execute("DELETE FROM backup_codes WHERE user_id=?", (uid,))
        db.executemany("INSERT INTO backup_codes (user_id, code_hmac) VALUES (?, ?)",
                       [(uid, hash_backup_code(c, app.config["PEPPER"])) for c in codes])
        db.commit()
        log_event(uid, "backup_codes_regenerated", client_ip())
        return render_template("backup_codes.html", codes=codes, first_time=False)

    @app.post("/security/reset-2fa")
    @login_required
    def reset_2fa():
        """Смяна на устройството: изисква и двата фактора (OWASP — повторна автентикация)."""
        key = box.decrypt(g.user["totp_secret_enc"])
        ok_pw = verify_password(request.form.get("password", ""), g.user["password_hash"])
        step = totp.verify_totp(key, request.form.get("code", ""),
                                last_used_step=g.user["totp_last_step"], unix_time=now())
        if not (ok_pw and step is not None):
            flash("За смяна на устройството са нужни паролата и валиден TOTP код.", "error")
            return redirect(url_for("dashboard"))
        db, uid = get_db(), g.user["id"]
        db.execute("UPDATE users SET totp_secret_enc=NULL, totp_pending_enc=NULL, totp_last_step=-1 WHERE id=?",
                   (uid,))
        db.execute("DELETE FROM backup_codes WHERE user_id=?", (uid,))
        db.commit()
        log_event(uid, "totp_reset", client_ip())
        start_session(enroll_uid=uid, preauth_time=now())
        flash("Старият ключ е изтрит. Сканирайте новия QR код.", "info")
        return redirect(url_for("setup_2fa"))

    @app.post("/logout")
    def logout():
        uid = session.get("uid")
        if uid:
            log_event(uid, "logout", client_ip())
        session.clear()
        flash("Излязохте от профила.", "info")
        return redirect(url_for("index"))

    # ---------------------------------------------------------------- CLI --
    @app.cli.command("unlock-user")
    @click.argument("username")
    def unlock_user(username):
        """Отключва профил след твърдо блокиране (администраторска операция)."""
        db = get_db()
        cur = db.execute("UPDATE users SET failed_attempts=0, locked_until=0, hard_locked=0 WHERE username=?",
                         (username,))
        db.commit()
        click.echo("Отключен." if cur.rowcount else "Няма такъв потребител.")

    return app
