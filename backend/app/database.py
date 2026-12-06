import os
from sqlalchemy import create_engine, event, Index
from sqlalchemy.orm import DeclarativeBase, sessionmaker

class Base(DeclarativeBase):
    pass

engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///netguard.db"), pool_pre_ping=True)
if engine.dialect.name == "sqlite":
    @event.listens_for(engine, "connect")
    def sqlite_settings(connection, _):
        cursor = connection.cursor()
        try:
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()
Session = sessionmaker(bind=engine)

def initialize():
    from . import models
    Base.metadata.create_all(engine)
    specs = [
        ("ix_flows_created_at", models.Flow.__table__, ("created_at",)),
        ("ix_flows_sensor_created", models.Flow.__table__, ("sensor_id", "created_at")),
        ("ix_alerts_flow_id", models.Alert.__table__, ("flow_id",)),
        ("ix_alerts_created_at", models.Alert.__table__, ("created_at",)),
    ]
    for name, table, columns in specs:
        index = next((i for i in table.indexes if i.name == name), None)
        if index is None:
            index = Index(name, *(table.c[c] for c in columns))
        index.create(bind=engine, checkfirst=True)
