from datetime import datetime, timezone
from threading import Lock
from time import monotonic
from flask import Blueprint, jsonify
from sqlalchemy import String, DateTime, select
from sqlalchemy.orm import Mapped, mapped_column
from .database import Base, Session

class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    action: Mapped[str] = mapped_column(String(80))
    outcome: Mapped[str] = mapped_column(String(30))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

def audit(action, outcome):
    with Session.begin() as db:
        db.add(AuditEvent(action=action, outcome=outcome))

security_api = Blueprint("security", __name__, url_prefix="/api/security")

@security_api.get("/audit")
def events():
    with Session() as db:
        rows = db.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(200))
        return jsonify(items=[dict(id=r.id,action=r.action,outcome=r.outcome,created_at=r.created_at.isoformat()) for r in rows])

_lock = Lock()
_attempts = {}
def allow_login(key):
    now = monotonic()
    with _lock:
        for k in list(_attempts):
            if now - _attempts[k][0] >= 300:
                del _attempts[k]
        if key not in _attempts and len(_attempts) >= 4096:
            return False
        start, count = _attempts.get(key, (now, 0))
        if count >= 5:
            return False
        _attempts[key] = (start, count + 1)
        return True
