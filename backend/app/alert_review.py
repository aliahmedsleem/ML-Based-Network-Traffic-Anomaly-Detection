from datetime import datetime, timezone
from flask import Blueprint, jsonify, request
from sqlalchemy import String, ForeignKey, DateTime, select
from sqlalchemy.orm import Mapped, mapped_column
from .database import Base, Session
from .models import Alert, Flow
from .security import AuditEvent

class AlertReview(Base):
    __tablename__ = "alert_reviews"
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), primary_key=True)
    status: Mapped[str] = mapped_column(String(24), default="open")
    severity: Mapped[str] = mapped_column(String(16), default="unassigned")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

alert_api = Blueprint("alert_review", __name__, url_prefix="/api/alert-review")

@alert_api.get("")
def inventory():
    with Session() as db:
        rows = db.execute(select(Alert, Flow, AlertReview).join(Flow, Flow.id == Alert.flow_id).outerjoin(AlertReview, AlertReview.alert_id == Alert.id).order_by(Alert.id.desc()).limit(200))
        return jsonify(items=[dict(id=a.id, flow_id=f.id, model=a.model, label=a.label, score=a.score, source_ip=f.source_ip, destination_ip=f.destination_ip, protocol=f.protocol, destination_port=f.destination_port, packets=f.packets, bytes_total=f.bytes_total, duration_seconds=f.duration_seconds, status=v.status if v else "open", severity=v.severity if v else "unassigned", created_at=a.created_at.isoformat()) for a,f,v in rows])

@alert_api.patch("/<int:aid>")
def review(aid):
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or body.get("status") not in ("open","investigating","resolved","false_positive") or body.get("severity") not in ("unassigned","low","medium","high","critical"):
        return jsonify(error="Invalid review status or severity"), 400
    with Session.begin() as db:
        if not db.get(Alert, aid):
            return jsonify(error="Alert not found"), 404
        row = db.get(AlertReview, aid)
        if row is None:
            row = AlertReview(alert_id=aid)
            db.add(row)
        row.status = body["status"]
        row.severity = body["severity"]
        row.updated_at = datetime.now(timezone.utc)
        db.add(AuditEvent(action="alert_review", outcome="success"))
    return jsonify(ok=True)
