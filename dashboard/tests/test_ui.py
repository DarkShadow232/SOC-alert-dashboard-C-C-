from __future__ import annotations

import re

from sqlalchemy import select

from app.models import Alert, AlertNote, Tenant

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def _login(client):
    response = client.post(
        "/login",
        data={"email": "admin@kestrel.local", "password": "AdminPass!2345", "next": "/"},
        follow_redirects=False,
    )
    assert response.status_code == 303


def test_login_and_pages_render(client):
    client.cookies.clear()
    page = client.get("/login")
    assert page.status_code == 200
    assert "KESTREL" in page.text

    _login(client)
    for path in ("/", "/alerts", "/agents", "/detections", "/audit", "/settings"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert "Kestrel" in response.text or "KESTREL" in response.text


def test_triage_requires_csrf_and_updates_alert(client, db):
    client.cookies.clear()
    _login(client)

    tenant = db.execute(select(Tenant).where(Tenant.slug == "kestrel-labs")).scalar_one()
    alert = db.execute(
        select(Alert).where(Alert.tenant_id == tenant.id).order_by(Alert.ts.desc()).limit(1)
    ).scalar_one()

    detail = client.get(f"/alerts/{alert.id}")
    assert detail.status_code == 200
    match = CSRF_RE.search(detail.text)
    assert match, "triage form must carry a CSRF token"

    rejected = client.post(
        f"/alerts/{alert.id}/triage",
        data={"status": "closed", "note": "missing csrf", "csrf_token": "wrong"},
        follow_redirects=False,
    )
    assert rejected.status_code == 403

    accepted = client.post(
        f"/alerts/{alert.id}/triage",
        data={
            "status": "closed",
            "assignee_id": "",
            "note": "Verified synthetic source; closing for the demonstration.",
            "csrf_token": match.group(1),
        },
        follow_redirects=False,
    )
    assert accepted.status_code == 303

    db.expire_all()
    updated = db.get(Alert, alert.id)
    assert updated.status == "closed"
    notes = db.execute(
        select(AlertNote).where(AlertNote.alert_id == alert.id)
    ).scalars().all()
    assert any("synthetic source" in note.body for note in notes)


def test_viewer_role_is_read_only(client, db):
    from app.auth import hash_password
    from app.models import User

    tenant = db.execute(select(Tenant).where(Tenant.slug == "kestrel-labs")).scalar_one()
    viewer = db.execute(select(User).where(User.role == "viewer")).scalars().first()
    if viewer is None:
        viewer = User(
            tenant_id=tenant.id,
            email="viewer@kestrel.local",
            name="Vera Viewer",
            role="viewer",
            password_hash=hash_password("ViewerPass!2345"),
        )
        db.add(viewer)
        db.commit()

    client.cookies.clear()
    response = client.post(
        "/login",
        data={"email": viewer.email, "password": "ViewerPass!2345", "next": "/"},
        follow_redirects=False,
    )
    assert response.status_code == 303

    alert = db.execute(
        select(Alert).where(Alert.tenant_id == tenant.id).limit(1)
    ).scalar_one()
    detail = client.get(f"/alerts/{alert.id}")
    assert detail.status_code == 200
    assert "read-only" in detail.text
