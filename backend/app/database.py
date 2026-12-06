import os
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

class Base(DeclarativeBase):
    pass

engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///netguard.db"))
Session = sessionmaker(bind=engine)

def initialize():
    from . import models
    Base.metadata.create_all(engine)
