"""Shared pytest fixtures.

Environment is configured before importing the application so the cached
Settings object points at a disposable SQLite database.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

TEST_DB = Path(__file__).parent / "pytest.db"
TEST_DB.unlink(missing_ok=True)

os.environ.update(
    {
        "KESTREL_DATABASE_URL": f"sqlite:///{TEST_DB}",
        "KESTREL_SECRET_KEY": "pytest-secret-key-0123456789abcdef0123456789abcdef",
        "KESTREL_DEMO_MODE": "false",
        "KESTREL_DEMO_SEED": "false",
        "KESTREL_INDEXER_URL": "",
        "KESTREL_REDIS_URL": "",
        "KESTREL_BOOTSTRAP_ADMIN_PASSWORD": "AdminPass!2345",
        "KESTREL_BOOTSTRAP_ANALYST_PASSWORD": "AnalystPass!2345",
        "KESTREL_BOOTSTRAP_API_KEY": "kst_live_pytest_ingest_key_0123456789",
        "KESTREL_PUBLIC_ORIGIN": "http://testserver",
    }
)

from fastapi.testclient import TestClient  # noqa: E402

from app.db import SessionLocal, engine, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Alert, Tenant  # noqa: E402

init_db()


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def tenant(db) -> Tenant:
    import uuid

    row = Tenant(slug=f"test-{uuid.uuid4().hex[:8]}", name="Test Workspace")
    db.add(row)
    db.commit()
    return row


@pytest.fixture(scope="session", autouse=True)
def _cleanup():
    yield
    engine.dispose()
    TEST_DB.unlink(missing_ok=True)


@pytest.fixture()
def seeded_alert(db, tenant) -> Alert:
    from datetime import timedelta

    from app.models import utcnow

    row = Alert(
        tenant_id=tenant.id,
        rule_id="KST-999",
        rule_name="Fixture alert",
        severity="medium",
        level=7,
        ts=utcnow() - timedelta(minutes=3),
        last_seen=utcnow() - timedelta(minutes=1),
        status="open",
        src_ip="203.0.113.99",
        username="fixture",
        host="fixture-host",
        detail="Created by the test suite.",
        mitre=["T1078"],
    )
    db.add(row)
    db.commit()
    return row
