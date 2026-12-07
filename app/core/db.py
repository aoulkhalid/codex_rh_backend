from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings

# lock_timeout: a request must fail fast rather than hang forever if a row lock is ever contended.
engine = create_engine(get_settings().database_url, pool_pre_ping=True,
                       connect_args={"options": "-c lock_timeout=8000 -c statement_timeout=30000"})
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db() -> Iterator[Session]:
    """One transaction per request. Services flush; the route (or this dependency) commits."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
