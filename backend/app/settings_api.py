import os
from flask import Blueprint, jsonify
from sqlalchemy import text
from .database import engine
from .capture import capture

settings_api = Blueprint("settings", __name__, url_prefix="/api/settings")

@settings_api.get("")
def settings():
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        database_ok = True
    except Exception:
        database_ok = False
    return jsonify(database={"type":engine.dialect.name,"connected":database_ok},
                   capture=capture.status(), live_inference=False,
                   security={"password_configured":bool(os.getenv("NETGUARD_PASSWORD_HASH")),
                             "persistent_session_secret":bool(os.getenv("NETGUARD_SESSION_SECRET")),
                             "sensor_registration_configured":bool(os.getenv("NETGUARD_ADMIN_TOKEN")),
                             "secure_cookie":os.getenv("NETGUARD_HTTPS")=="1"},
                   limits={"upload_mib":32,"capture_flush_seconds":5,"sensor_batch":500},
                   mode="local research prototype")
