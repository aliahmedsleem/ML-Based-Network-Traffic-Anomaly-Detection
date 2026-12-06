import os
import hmac
import hashlib
import secrets
import math
from datetime import datetime, timezone
from ipaddress import ip_address
from flask import Blueprint, jsonify, request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from .database import Session, Base
from .models import Sensor, Flow
from .security import AuditEvent
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import ForeignKey, String

class SensorCredential(Base):
    __tablename__ = "sensor_credentials"
    sensor_id: Mapped[int] = mapped_column(ForeignKey("sensors.id"), primary_key=True)
    digest: Mapped[str] = mapped_column(String(64))

sensor_api = Blueprint("sensor_management", __name__, url_prefix="/api/sensors")

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

@sensor_api.post("/register")
def register():
    admin = os.environ.get("NETGUARD_ADMIN_TOKEN", "")
    if not admin or not hmac.compare_digest(request.headers.get("Authorization", ""), "Bearer " + admin):
        return jsonify(error="Administrator authorization required"), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("name"), str) or not 1 <= len(body["name"].strip()) <= 120:
        return jsonify(error="Valid sensor name required"), 400
    token = secrets.token_urlsafe(32)
    try:
        with Session.begin() as db:
            sensor = Sensor(name=body["name"].strip(), mode="lan_sensor")
            db.add(sensor)
            db.flush()
            sid = sensor.id
            db.add(SensorCredential(sensor_id=sid, digest=digest(token)))
            db.add(AuditEvent(action='sensor_register', outcome='success'))
        return jsonify(id=sid, token=token), 201
    except IntegrityError:
        return jsonify(error="Sensor name already registered"), 409

@sensor_api.post("/<int:sid>/ingest")
def ingest(sid):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify(error="Sensor authorization required"), 401
    with Session.begin() as db:
        credential = db.get(SensorCredential, sid)
        sensor = db.get(Sensor, sid)
        if not credential or not sensor or not hmac.compare_digest(credential.digest, digest(auth[7:])):
            return jsonify(error="Invalid sensor credentials"), 401
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or body.get("schema") != "directional-ip-v1" or not isinstance(body.get("flows"), list) or len(body["flows"]) > 500:
            return jsonify(error="Expected directional-ip-v1 and up to 500 flows"), 400
        validated = []
        try:
            for row in body["flows"]:
                if not isinstance(row, dict):
                    raise ValueError()
                item = {k: str(ip_address(row[k])) for k in ("source_ip", "destination_ip")}
                item["protocol"] = row["protocol"]
                if item["protocol"] not in ("TCP","UDP","ICMP","OTHER"):
                    raise ValueError()
                for k in ("source_port","destination_port","packets","bytes_total"):
                    v = row[k]
                    if type(v) is not int or not 0 <= v <= (65535 if k.endswith("port") else 2147483647):
                        raise ValueError()
                    item[k] = v
                duration = float(row["duration_seconds"])
                if not math.isfinite(duration) or duration < 0:
                    raise ValueError()
                item["duration_seconds"] = duration
                validated.append(item)
        except (ValueError, TypeError, KeyError, OverflowError):
            return jsonify(error="Invalid flow record"), 400
        for item in validated:
            db.add(Flow(sensor_id=sid, **item))
        sensor.last_seen = datetime.now(timezone.utc)
        return jsonify(accepted=len(validated))

@sensor_api.post("/<int:sid>/revoke")
def revoke(sid):
    with Session.begin() as db:
        sensor = db.get(Sensor, sid)
        if not sensor:
            return jsonify(error="Sensor not found"), 404
        credential = db.get(SensorCredential, sid)
        if credential:
            db.delete(credential)
        db.add(AuditEvent(action="sensor_revoke", outcome="success"))
    return jsonify(ok=True)

@sensor_api.post("/<int:sid>/rotate")
def rotate(sid):
    token = secrets.token_urlsafe(32)
    with Session.begin() as db:
        if not db.get(Sensor, sid):
            return jsonify(error="Sensor not found"), 404
        credential = db.get(SensorCredential, sid)
        if credential:
            credential.digest = digest(token)
        else:
            db.add(SensorCredential(sensor_id=sid, digest=digest(token)))
        db.add(AuditEvent(action="sensor_rotate", outcome="success"))
    return jsonify(id=sid, token=token)
