"""Database engine, session management, and schema initialization."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import get_database_url


class Base(DeclarativeBase):
    """Base declarative class for SQLAlchemy ORM models."""


_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_configured_url: str | None = None


def _build_engine(database_url: str) -> Engine:
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    if database_url.startswith("sqlite:///"):
        db_file = database_url.removeprefix("sqlite:///")
        if db_file and db_file != ":memory:":
            Path(db_file).parent.mkdir(parents=True, exist_ok=True)
    return create_engine(database_url, connect_args=connect_args, future=True)


def get_engine(database_url: str | None = None) -> Engine:
    """Return the active SQLAlchemy engine, rebuilding if the URL changed."""
    global _engine, _session_factory, _configured_url
    target_url = database_url or get_database_url()
    if _engine is None or _configured_url != target_url:
        if _engine is not None:
            _engine.dispose()
        _engine = _build_engine(target_url)
        _session_factory = sessionmaker(
            bind=_engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
        _configured_url = target_url
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Return the bound sessionmaker."""
    get_engine()
    assert _session_factory is not None
    return _session_factory


def init_db(database_url: str | None = None) -> None:
    """Create all database tables idempotently."""
    import backend.models  # noqa: F401 - register ORM models before create_all

    engine = get_engine(database_url)
    Base.metadata.create_all(bind=engine)


def reset_engine() -> None:
    """Dispose the cached engine (used primarily by tests)."""
    global _engine, _session_factory, _configured_url
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None
    _configured_url = None


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session."""
    session_factory = get_session_factory()
    db = session_factory()
    try:
        yield db
    finally:
        db.close()
