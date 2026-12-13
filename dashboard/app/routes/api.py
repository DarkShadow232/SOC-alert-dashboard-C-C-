"""JSON API: ingestion, alert queries, triage and the live stream."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import cache
from ..auth import (
    authenticate_api_key,
    client_ip,
    create_session_token,
    rate_limit_key,
    require_csrf,
    require_role,
    require_user,
    verify_password,
)
from ..config import settings
from ..db import SessionLocal, get_db
from ..detection import evaluate_event, rule_summary
from ..indexer import IndexerClient, sync_once
from ..metrics import ALERTS_CREATED, EVENTS_INGESTED, INDEXER_UP
from ..models import Alert, AlertNote, ApiKey, AuditLog, Event, Tenant, User, utcnow
from ..ratelimit import limiter
from ..seed import upsert_agent
from ..services import (
    agent_to_dict,
    alert_counts,
    alert_to_dict,
    iso,
    list_alerts,
    overview,
    tenant_usage,
    user_to_dict,
)

router = APIRouter(prefix="/api/v1", tags=["api"])

EVENT_ALIASES = {
    "failed_login": "login_failed",
    "login_failure": "login_failed",
    "auth_failure": "login_failed",
    "authentication_failure": "login_failed",
    "successful_login": "login_success",
    "login_ok": "login_success",
    "auth_success": "login_success",
    "authentication_success": "login_success",
    "request": "http_request",
    "web_request": "http_request",
    "access": "http_request",
}


class LoginRequest(BaseModel):
    email: str
    password: str


class EventIn(BaseModel):
    timestamp: datetime | None = None
    event_type: str = Field(min_length=2, max_length=60)
    outcome: str | None = Field(default=None, max_length=20)
    username: str | None = Field(default=None, max_length=120)
    src_ip: str | None = Field(default=None, max_length=64)
    host: str | None = Field(default=None, max_length=160)
    message: str | None = Field(default=None, max_length=4000)
    source: str | None = Field(default=None, max_length=40)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AlertUpdate(BaseModel):
    status: Literal["open", "acknowledged", "closed"] | None = None
    assignee_id: str | None = None


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


def normalize_event_type(raw: str, outcome: str | None) -> str:
    value = raw.strip().lower().replace(" ", "_").replace("-", "_")
    value = EVENT_ALIASES.get(value, value)
    if value in ("login", "auth", "authentication"):
        if (outcome or "").lower() in ("success", "succeeded", "ok"):
            return "login_success"
        return "login_failed"
    return value[:60]


def require_api_key(
    request: Request,
    db: Session = Depends(get_db),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> tuple[ApiKey, Tenant]:
    record = authenticate_api_key(db, x_api_key)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A valid X-API-Key is required for ingestion",
        )
    tenant = db.get(Tenant, record.tenant_id)
    if tenant is None:
        raise HTTPException(status_code=403, detail="API key tenant no longer exists")

    allowed, retry_after = limiter.allow(
        f"ingest:{record.prefix}:{rate_limit_key(request)}", settings.ingest_rate_per_min
    )
    if not allowed:
        db.commit()
        raise HTTPException(
            status_code=429,
            detail="Ingestion rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    db.commit()
    return record, tenant


def _require_api_write(request: Request) -> None:
    """Bearer-authenticated calls need no CSRF; cookie sessions must send the token."""
    if request.headers.get("authorization", "").lower().startswith("bearer "):
        return
    require_csrf(request, request.headers.get("x-csrf-token"))


@router.post("/ingest", status_code=202)
@router.post("/events", status_code=202, include_in_schema=False)
def ingest_event(
    event_in: EventIn,
    request: Request,
    auth: tuple[ApiKey, Tenant] = Depends(require_api_key),
    db: Session = Depends(get_db),
):
    _, tenant = auth
    if event_in.timestamp is None:
        ts = utcnow()
    elif event_in.timestamp.tzinfo is not None:
        ts = event_in.timestamp.astimezone(UTC).replace(tzinfo=None)
    else:
        ts = event_in.timestamp

    event = Event(
        tenant_id=tenant.id,
        ts=ts,
        received_at=utcnow(),
        source=(event_in.source or "api")[:40],
        event_type=normalize_event_type(event_in.event_type, event_in.outcome),
        outcome=(event_in.outcome or "")[:20] or None,
        username=(event_in.username or "")[:120] or None,
        src_ip=(event_in.src_ip or "")[:64] or None,
        host=(event_in.host or "")[:160] or None,
        message=(event_in.message or "")[:4000] or None,
        raw={"metadata": event_in.metadata, "client_ip": client_ip(request)},
    )
    db.add(event)
    db.flush()
    alerts = evaluate_event(db, event)
    if event.host:
        upsert_agent(db, tenant.id, event.host, event.src_ip)
    db.commit()

    EVENTS_INGESTED.labels(result="accepted").inc()
    for alert in alerts:
        ALERTS_CREATED.labels(severity=alert.severity, rule_id=alert.rule_id).inc()

    return {
        "accepted": True,
        "event_id": event.id,
        "event_type": event.event_type,
        "alerts": [alert_to_dict(a) for a in alerts],
    }


@router.get("/me")
def me(user: User = Depends(require_user), db: Session = Depends(get_db)):
    tenant = db.get(Tenant, user.tenant_id)
    return {"user": user_to_dict(user), "tenant": {"slug": tenant.slug, "name": tenant.name}}


@router.post("/auth/token")
def issue_token(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token, _ = create_session_token(user)
    user.last_login_at = utcnow()
    db.commit()
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": settings.session_ttl_minutes * 60,
        "role": user.role,
    }


@router.get("/alerts")
def alerts(
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    source: str | None = Query(default=None),
    q: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    rows, total = list_alerts(
        db,
        user.tenant_id,
        severity=severity,
        status=status_filter,
        source=source,
        query=q,
        page=page,
        page_size=page_size,
    )
    return {
        "items": [alert_to_dict(a) for a in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "severity_counts": alert_counts(db, user.tenant_id),
    }


@router.get("/alerts/stream")
async def stream_alerts(
    request: Request,
    user: User = Depends(require_user),
):
    tenant_id = user.tenant_id
    sent: set[str] = set()
    started = time.monotonic()
    since = utcnow()

    async def generator():
        nonlocal since
        yield "retry: 5000\n\nevent: ready\ndata: {\"connected\": true}\n\n"
        heartbeat = 0
        while time.monotonic() - started < 240:
            if await request.is_disconnected():
                break
            with SessionLocal() as db:
                rows = db.execute(
                    select(Alert)
                    .where(Alert.tenant_id == tenant_id)
                    .where(Alert.created_at >= since)
                    .order_by(Alert.created_at.asc())
                    .limit(50)
                ).scalars().all()
                since = utcnow()
            fresh = [alert_to_dict(row) for row in rows if row.id not in sent]
            for item in fresh:
                sent.add(item["id"])
            if fresh:
                payload = json.dumps({"alerts": fresh}, separators=(",", ":"))
                yield f"event: alerts\ndata: {payload}\n\n"
            heartbeat += 1
            if heartbeat % 4 == 0:
                yield ": keepalive\n\n"
            await asyncio.sleep(4)

    headers = {
        "Cache-Control": "no-cache, no-transform",
        "X-Accel-Buffering": "no",
        "Connection": "keep-alive",
    }
    return StreamingResponse(generator(), media_type="text/event-stream", headers=headers)


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: str, user: User = Depends(require_user), db: Session = Depends(get_db)):
    alert = db.execute(
        select(Alert).where(Alert.id == alert_id).where(Alert.tenant_id == user.tenant_id)
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    payload = alert_to_dict(alert)
    payload["notes"] = [
        {"author": note.author, "body": note.body, "created_at": iso(note.created_at)}
        for note in alert.notes
    ]
    return payload


@router.patch("/alerts/{alert_id}")
def update_alert(
    alert_id: str,
    payload: AlertUpdate,
    request: Request,
    user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    _require_api_write(request)
    alert = db.execute(
        select(Alert).where(Alert.id == alert_id).where(Alert.tenant_id == user.tenant_id)
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    if payload.status:
        alert.status = payload.status
    if payload.assignee_id is not None:
        if payload.assignee_id == "":
            alert.assignee_id = None
        else:
            assignee = db.get(User, payload.assignee_id)
            if assignee is None or assignee.tenant_id != user.tenant_id:
                raise HTTPException(status_code=400, detail="Invalid assignee")
            alert.assignee_id = assignee.id
    db.add(
        AuditLog(
            tenant_id=user.tenant_id,
            user_id=user.id,
            actor=user.email,
            action="alert.update",
            target=alert.id,
            detail=f"status={alert.status}",
            ip=client_ip(request),
        )
    )
    db.commit()
    return alert_to_dict(alert)


@router.post("/alerts/{alert_id}/notes", status_code=201)
def add_note(
    alert_id: str,
    payload: NoteIn,
    request: Request,
    user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    _require_api_write(request)
    alert = db.execute(
        select(Alert).where(Alert.id == alert_id).where(Alert.tenant_id == user.tenant_id)
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    note = AlertNote(
        alert_id=alert.id,
        tenant_id=user.tenant_id,
        user_id=user.id,
        author=user.name,
        body=payload.body,
    )
    db.add(note)
    db.add(
        AuditLog(
            tenant_id=user.tenant_id,
            user_id=user.id,
            actor=user.email,
            action="alert.note",
            target=alert.id,
            detail=payload.body[:200],
            ip=client_ip(request),
        )
    )
    db.commit()
    return {"id": note.id, "created_at": iso(note.created_at)}


@router.get("/agents")
def agents(user: User = Depends(require_user), db: Session = Depends(get_db)):
    from ..models import Agent

    rows = db.execute(select(Agent).where(Agent.tenant_id == user.tenant_id)).scalars().all()
    return {"items": [agent_to_dict(agent) for agent in rows]}


@router.get("/stats/overview")
def stats(
    hours: int = Query(default=24, ge=1, le=168),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    return overview(db, user.tenant_id, hours=hours)


@router.get("/rules")
def rules(user: User = Depends(require_user)):
    return {"items": rule_summary()}


@router.get("/usage")
def usage(user: User = Depends(require_user), db: Session = Depends(get_db)):
    tenant = db.get(Tenant, user.tenant_id)
    return tenant_usage(db, tenant)


@router.post("/sync/wazuh")
def sync_wazuh(
    request: Request,
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    _require_api_write(request)
    tenant = db.get(Tenant, user.tenant_id)
    inserted = sync_once(db, tenant)
    return {"inserted": inserted, "indexer": IndexerClient().health()}


@router.get("/status")
def platform_status(user: User = Depends(require_user)):
    indexer = IndexerClient().health()
    INDEXER_UP.set(1 if indexer.get("status") == "ok" else 0)
    return {
        "service": settings.app_name,
        "version": settings.version,
        "environment": settings.environment,
        "database": "ok",
        "cache": cache.ping(),
        "indexer": indexer,
        "detections": len(rule_summary()),
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
    }
