"""Lab08 DAST demo: hardened implementation for the local training stand."""

import os
import secrets
import sqlite3

from flask import Flask, abort, render_template_string, request, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Set COOKIE_SECURE=1 only behind HTTPS; the training stand uses HTTP.
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
)

DB_PATH = os.environ.get("APP_DB_PATH", "app.db")


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS users (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   username TEXT,
                   password TEXT,
                   role TEXT)"""
        )
        conn.execute("DELETE FROM users")
        # Lab-only accounts: random passwords unless injected via environment. Hashes stored in SQLite.
        for username, password, role in (
            ("admin", os.environ.get("DEMO_ADMIN_PASSWORD") or secrets.token_urlsafe(24), "admin"),
            ("user", os.environ.get("DEMO_USER_PASSWORD") or secrets.token_urlsafe(24), "user"),
        ):
            conn.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), role),
            )


def current_user():
    user_id = session.get("user_id")
    if not isinstance(user_id, int):
        return None
    with sqlite3.connect(DB_PATH) as conn:
        return conn.execute(
            "SELECT id, username, role FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()


@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "geolocation=(), camera=(), microphone=()"
    )
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@app.route("/")
def index():
    return render_template_string("""
    <h1>DAST Demo App - Hardened</h1>
    <p>Учебное приложение после исправлений безопасности.</p>
    <ul>
      <li><a href="/echo?msg=Hello">Echo</a></li>
      <li><a href="/search?username=admin">Search</a></li>
      <li><a href="/login">Login</a></li>
      <li><a href="/profile">Profile</a></li>
      <li><a href="/admin">Admin</a></li>
      <li><a href="/files/">Files (restricted)</a></li>
    </ul>
    """)


@app.route("/echo")
def echo():
    return render_template_string("""
    <h2>Echo</h2>
    <p>Сообщение: {{ msg }}</p>
    <a href="/">Назад</a>
    """, msg=request.args.get("msg", ""))


@app.route("/search")
def search():
    username = request.args.get("username", "")
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute(
            "SELECT id, username, role FROM users WHERE username = ?",
            (username,),
        ).fetchall()
    return render_template_string("""
    <h2>Поиск пользователя</h2>
    {% if rows %}
      <ul>
      {% for id, username, role in rows %}
        <li>{{ id }} – {{ username }} ({{ role }})</li>
      {% endfor %}
      </ul>
    {% else %}
      <p>Ничего не найдено</p>
    {% endif %}
    <a href="/">Назад</a>
    """, rows=rows)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template_string("""
        <h2>Логин</h2>
        <form method="post">
          <label>Username: <input name="username"></label>
          <label>Password: <input name="password" type="password"></label>
          <button type="submit">Login</button>
        </form>
        <a href="/">Назад</a>
        """)

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT id, username, password FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    if not row or not check_password_hash(row[2], password):
        return render_template_string("<h2>Неверные учётные данные</h2>"), 401

    session.clear()
    session["user_id"] = row[0]
    return render_template_string("""
    <h2>Добро пожаловать, {{ username }}!</h2>
    <a href="/">На главную</a>
    """, username=row[1])


@app.route("/profile")
def profile():
    user = current_user()
    if user is None:
        abort(403)
    return render_template_string("""
    <h2>Профиль пользователя</h2>
    <p>Имя: {{ username }}</p>
    <p>Роль: {{ role }}</p>
    """, username=user[1], role=user[2])


@app.route("/admin")
def admin():
    user = current_user()
    if user is None or user[2] != "admin":
        abort(403)
    return render_template_string("""
    <h2>Admin panel</h2>
    <p>Доступ предоставлен после серверной проверки роли.</p>
    """)


@app.route("/files/")
@app.route("/files/<path:subpath>")
def files(subpath=""):
    # Neither a directory listing nor sensitive files are public endpoints.
    abort(403)


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=8080, debug=False)
