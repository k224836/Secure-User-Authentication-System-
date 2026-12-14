"""Flask front-end for the socket-based authentication service."""

from __future__ import annotations

import os
import secrets

from flask import Flask, abort, redirect, render_template_string, request, session, url_for

from client import send_credentials, send_request

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

BASE_HTML = """<!doctype html>
<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
<title>{{ title }}</title><style>
body{font-family:Arial,sans-serif;background:#f4f6f8;margin:0;color:#202833}.wrap{max-width:520px;margin:8vh auto;padding:28px;background:white;border-radius:12px;box-shadow:0 5px 24px #0001}
input{display:block;width:100%;box-sizing:border-box;padding:11px;margin:8px 0 16px;border:1px solid #ccd3dc;border-radius:6px}button{padding:10px 16px;background:#2457a7;color:white;border:0;border-radius:6px;cursor:pointer}
a{color:#2457a7}.message{padding:10px;background:#f0f4fa;border-radius:6px}nav{display:flex;gap:14px;margin-top:20px}
</style></head><body><main class=\"wrap\">{{ body|safe }}</main></body></html>"""


def page(title: str, body: str, **context: object) -> str:
    return render_template_string(BASE_HTML, title=title, body=render_template_string(body, **context))


LOGIN_BODY = """<h1>Sign in</h1>{% if message %}<p class=\"message\">{{ message }}</p>{% endif %}
<form method=\"post\"><label>Username<input name=\"username\" required autocomplete=\"username\"></label>
<label>Password<input name=\"password\" type=\"password\" required autocomplete=\"current-password\"></label><button type=\"submit\">Login</button></form>
<p><a href=\"{{ url_for('register') }}\">Create an account</a></p>"""

REGISTER_BODY = """<h1>Create account</h1>{% if message %}<p class=\"message\">{{ message }}</p>{% endif %}
<form method=\"post\"><label>Username<input name=\"username\" required minlength=\"3\" maxlength=\"32\" autocomplete=\"username\"></label>
<label>Password<input name=\"password\" type=\"password\" required minlength=\"8\" autocomplete=\"new-password\"></label><button type=\"submit\">Register</button></form>
<p><a href=\"{{ url_for('login') }}\">Back to login</a></p>"""


@app.get("/")
def index():
    if not session.get("token"):
        return redirect(url_for("login"))
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        result = send_credentials(request.form.get("username", ""), request.form.get("password", ""), "login")
        if result.get("status") == "success":
            session.clear()
            session["token"] = result["token"]
            return redirect(url_for("dashboard"))
        message = str(result.get("message", "Login failed."))
    return page("Sign in", LOGIN_BODY, message=message)


@app.route("/register", methods=["GET", "POST"])
def register():
    message = ""
    if request.method == "POST":
        result = send_credentials(request.form.get("username", ""), request.form.get("password", ""), "register")
        message = str(result.get("message", "Registration failed."))
    return page("Create account", REGISTER_BODY, message=message)


def current_user() -> dict[str, str] | None:
    token = session.get("token")
    if not token:
        return None
    try:
        result = send_request({"action": "verify_token", "token": token})
    except (OSError, TimeoutError, ConnectionError, ValueError):
        return None
    return result if result.get("status") == "success" else None


@app.get("/dashboard")
def dashboard():
    user = current_user()
    if not user:
        session.clear()
        return redirect(url_for("login"))
    role = user.get("role", "user")
    admin_link = '<p><a href="/admin">Open administrator dashboard</a></p>' if role == "admin" else ""
    body = """<h1>Welcome, {{ username|e }}</h1><p>Your account role: <strong>{{ role|e }}</strong></p>
    <p>Your session token is not displayed on this page.</p>{{ admin_link|safe }}
    <nav><a href=\"{{ url_for('logout') }}\">Log out</a></nav>"""
    return page("User dashboard", body, username=user.get("username", ""), role=role, admin_link=admin_link)


@app.get("/admin")
def admin_dashboard():
    user = current_user()
    if not user:
        session.clear()
        return redirect(url_for("login"))
    if user.get("role") != "admin":
        abort(403)
    body = """<h1>Administrator dashboard</h1><p>Welcome, {{ username|e }}.</p>
    <p>This route is available only to accounts whose role is <strong>admin</strong>.</p>
    <nav><a href=\"{{ url_for('dashboard') }}\">User dashboard</a><a href=\"{{ url_for('logout') }}\">Log out</a></nav>"""
    return page("Administrator dashboard", body, username=user.get("username", ""))


@app.get("/logout")
def logout():
    token = session.get("token")
    if token:
        try:
            send_request({"action": "logout", "token": token})
        except (OSError, TimeoutError, ConnectionError, ValueError):
            pass
    session.clear()
    return redirect(url_for("login"))


@app.errorhandler(403)
def forbidden(_error):
    return page("Access denied", "<h1>403 — Access denied</h1><p>Your account does not have administrator privileges.</p><a href=\"/dashboard\">Back to dashboard</a>"), 403


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
