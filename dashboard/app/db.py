"""Database engine, session factory and idempotent initialisation."""

from __future__ import annotations

import logging
import time
from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from .config import settings

log = logging.getLogger(__name__)

_connect_args: dict = {}
if settings.is_sqlite:
    _connect_args = {"check_same_thread": False}
    # Ensure the parent directory exists for file-backed SQLite.
    if ":///" in settings.database_url:
        raw_path = settings.database_url.split(":///", 1)[1]
        if raw_path and raw_path != ":memory:":
            Path(raw_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)

engine: Engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    pool_size=10 if not settings.is_sqlite else 5,
    max_overflow=20 if not settings.is_sqlite else 5,
    connect_args=_connect_args,
    future=True,
)

if settings.is_sqlite:

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _connection_record):  # pragma: no cover
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, class_=Session)


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _wait_for_database(attempts: int = 30, delay_seconds: float = 2.0) -> None:
    """Wait for the database to accept connections.

    Kubernetes may start the dashboard before in-cluster PostgreSQL is ready (or
    before the VM data tier is reachable in the hybrid overlay). Retrying here
    keeps the pod in its startup window instead of crash-looping; the startup
    probe allows 60 seconds, which matches the default 30 x 2 s budget.
    """
    for attempt in range(1, attempts + 1):
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            return
        except OperationalError as exc:
            log.warning(
                "database not ready (attempt %s/%s): %s",
                attempt,
                attempts,
                getattr(exc, "orig", exc),
            )
            if attempt < attempts:
                time.sleep(delay_seconds)
    raise RuntimeError(f"database did not become ready after {attempts} attempts")


def init_db() -> None:
    """Create tables and seed bootstrap data.

    On PostgreSQL an advisory lock serialises concurrent starts (for example two
    dashboard replicas rolling out at the same time). This keeps schema creation
    and tenant/user seeding race-free without a separate migration job.
    """
    from . import models  # noqa: F401  (register metadata)
    from .seed import seed_all

    _wait_for_database()

    with engine.begin() as connection:
        if connection.dialect.name == "postgresql":
            connection.execute(text("SELECT pg_advisory_lock(623195710)"))
        try:
            models.Base.metadata.create_all(bind=connection)
        finally:
            if connection.dialect.name == "postgresql":
                connection.execute(text("SELECT pg_advisory_unlock(623195710)"))

    with SessionLocal() as db:
        locked = False
        if engine.dialect.name == "postgresql":
            # Serialise demo seeding across replicas: two pods must not create
            # the same synthetic timeline (and duplicate every alert).
            locked = bool(db.execute(text("SELECT pg_try_advisory_lock(623195710)")).scalar())
            if not locked:
                log.info("bootstrap already in progress on another replica")
                return
        try:
            seed_all(db)
        finally:
            if locked:
                db.execute(text("SELECT pg_advisory_unlock(623195710)"))
                db.commit()


def healthcheck() -> dict:
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    return {"database": "ok", "dialect": engine.dialect.name}
