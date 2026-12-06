import os
import secrets
import hmac
from datetime import timedelta
from flask import Blueprint, jsonify, request, session
from werkzeug.security import check_password_hash

from .security import audit, allow_login

auth_api = Blueprint("auth", __name__, url_prefix="/api/auth")

def configure_auth(app):
    app.secret_key = os.environ.get("NETGUARD_SESSION_SECRET") or secrets.token_hex(32)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      SESSION_COOKIE_SECURE=os.environ.get("NETGUARD_HTTPS") == "1",
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=8))
    @app.before_request
    def protect():
        if not request.path.startswith("/api/"):
            return
        if request.endpoint in {"health", "auth.login", "auth.status", "sensor_management.ingest"}:
            return
        if session.get("user") != "admin":
            return jsonify(error="Authentication required"), 401
        if request.method not in {"GET","HEAD","OPTIONS"}:
            if not hmac.compare_digest(request.headers.get("X-NetGuard-CSRF",""), session.get("csrf","!")):
                return jsonify(error="Invalid CSRF token"), 403

    @app.after_request
    def no_cache(response):
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
        return response

@auth_api.post("/login")
def login():
    password_hash = os.environ.get("NETGUARD_PASSWORD_HASH")
    if not password_hash:
        return jsonify(error="Administrator password is not configured"), 503
    if not allow_login(request.remote_addr or "unknown"):
        return jsonify(error="Too many login attempts"), 429, {"Retry-After":"300"}
    body = request.get_json(silent=True)
    if not isinstance(body,dict) or body.get("username") != "admin" or not isinstance(body.get("password"),str) or len(body["password"]) > 1024 or not check_password_hash(password_hash,body["password"]):
        audit("login", "denied")
        return jsonify(error="Invalid credentials"), 401
    audit("login", "success")
    session.clear()
    session.permanent = True
    session["user"] = "admin"
    session["csrf"] = secrets.token_urlsafe(32)
    return jsonify(user="admin",csrf=session["csrf"])

@auth_api.get("/status")
def status():
    return jsonify(user=session.get("user"),csrf=session.get("csrf"))

@auth_api.post("/logout")
def logout():
    audit("logout", "success")
    session.clear()
    return jsonify(ok=True)
