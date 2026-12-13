from __future__ import annotations

from sqlalchemy import select

from app.models import Alert, Event, Tenant

API_KEY = "kst_live_pytest_ingest_key_0123456789"


def test_ingest_requires_a_key(client):
    response = client.post("/api/v1/ingest", json={"event_type": "login_failed"})
    assert response.status_code == 401


def test_ingest_normalises_and_raises(client, db):
    headers = {"X-API-Key": API_KEY}
    replies = []
    for index in range(5):
        response = client.post(
            "/api/v1/ingest",
            headers=headers,
            json={
                "event_type": "failed_login",
                "username": "maya",
                "src_ip": "203.0.113.200",
                "host": "kestrel-client",
                "metadata": {"attempt": index},
            },
        )
        assert response.status_code == 202, response.text
        replies.append(response.json())

    assert replies[0]["event_type"] == "login_failed"
    assert replies[-1]["alerts"], "the fifth failure must raise KST-001"
    assert replies[-1]["alerts"][0]["rule_id"] == "KST-001"

    tenant = db.execute(select(Tenant).where(Tenant.slug == "kestrel-labs")).scalar_one()
    count = db.execute(
        select(Event).where(Event.tenant_id == tenant.id).where(Event.src_ip == "203.0.113.200")
    ).scalars().all()
    assert len(count) == 5


def test_token_login_and_alert_tenant_isolation(client, db, tenant):
    token_response = client.post(
        "/api/v1/auth/token",
        json={"email": "admin@kestrel.local", "password": "AdminPass!2345"},
    )
    assert token_response.status_code == 200
    token = token_response.json()["access_token"]

    foreign = Alert(
        tenant_id=tenant.id,
        rule_id="KST-777",
        rule_name="Foreign tenant alert",
        severity="low",
        level=4,
        status="open",
        detail="must not be visible to the bootstrap tenant",
    )
    db.add(foreign)
    db.commit()

    response = client.get(
        f"/api/v1/alerts/{foreign.id}", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 404

    listing = client.get("/api/v1/alerts?page_size=100", headers={"Authorization": f"Bearer {token}"})
    assert listing.status_code == 200
    ids = {item["id"] for item in listing.json()["items"]}
    assert foreign.id not in ids


def test_metrics_and_health(client):
    assert client.get("/healthz").json()["status"] == "ok"
    ready = client.get("/readyz")
    assert ready.status_code == 200
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert b"kestrel_http_requests_total" in metrics.content
