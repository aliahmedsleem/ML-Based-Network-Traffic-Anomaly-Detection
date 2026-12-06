from flask import Blueprint, jsonify
from sqlalchemy import select, func
from .database import Session
from .models import Sensor, Flow, Alert
from .sensor_api import SensorCredential

records = Blueprint("records", __name__, url_prefix="/api")

def serialize(record):
    return {c.name: (v.isoformat() if hasattr(v, "isoformat") else v)
            for c in record.__table__.columns
            for v in [getattr(record, c.name)]}

@records.get("/overview")
def overview():
    with Session() as db:
        return jsonify(observed_flows=db.scalar(select(func.count()).select_from(Flow)),
                       detected_anomalies=db.scalar(select(func.count()).select_from(Alert)),
                       registered_sensors=db.scalar(select(func.count()).select_from(Sensor)),
                       detection_rate=None)

@records.get("/sensors")
def sensors():
    with Session() as db:
        return jsonify(items=[dict(serialize(x), credential_active=active is not None) for x,active in db.execute(select(Sensor,SensorCredential.sensor_id).outerjoin(SensorCredential,SensorCredential.sensor_id==Sensor.id).order_by(Sensor.id.desc()).limit(200))])

@records.get("/flows")
def flows():
    with Session() as db:
        return jsonify(items=[serialize(x) for x in db.scalars(select(Flow).order_by(Flow.id.desc()).limit(200))])

@records.get("/alerts")
def alerts():
    with Session() as db:
        return jsonify(items=[serialize(x) for x in db.scalars(select(Alert).order_by(Alert.id.desc()).limit(200))])
