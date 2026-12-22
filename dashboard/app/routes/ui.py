"""Server-rendered UI routes (Jinja2)."""

from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import cache
from ..auth import (
    clear_session_cookies,
    client_ip,
    create_session_token,
    generate_api_key,
    hash_password,
    optional_user,
    rate_limit_key,
    require_csrf,
    require_role,
    require_user,
    set_session_cookies,
    verify_password,
)
from ..config import settings
from ..db import get_db, healthcheck
from ..detection import rule_summary
from ..indexer import IndexerClient, sync_agents, sync_once
from ..models import Agent, Alert, AlertNote, ApiKey, AuditLog, Tenant, User, utcnow
from ..ratelimit import limiter
from ..services import (
    SEVERITIES,
    STATUSES,
    agent_to_dict,
    alert_counts,
    alert_to_dict,
    list_alerts,
    overview,
    tenant_usage,
)
from ..web import base_context, templates

router = APIRouter(tags=["ui"])

MESSAGES = {
    "triaged": "Alert updated.",
    "noted": "Note added to the investigation.",
    "key-created": "API key created. Copy it now — it will not be shown again.",
    "key-revoked": "API key revoked.",
    "user-created": "User account created.",
    "logged-out": "You have been signed out.",
    "sync-done": "Wazuh indexer poll completed. New documents are now visible.",
    "sync-failed": "Wazuh poll failed. Check the indexer connectivity and credentials.",
}

ROLE_CHOICES = ("admin", "analyst", "viewer")


def _safe_next(value: str | None) -> str:
    if value and value.startswith("/") and not value.startswith("//"):
        return value
    return "/"


def _tenant(db: Session, user: User) -> Tenant:
    tenant = db.get(Tenant, user.tenant_id)
    if tenant is None:  # pragma: no cover - referential integrity should prevent this
        raise HTTPException(status_code=403, detail="Tenant no longer available")
    return tenant


def _audit(
    db: Session,
    user: User | None,
    tenant_id: str,
    action: str,
    request: Request,
    target: str | None = None,
    detail: str | None = None,
) -> None:
    db.add(
        AuditLog(
            tenant_id=tenant_id,
            user_id=user.id if user else None,
            actor=user.email if user else "anonymous",
            action=action,
            target=target,
            detail=detail,
            ip=client_ip(request),
        )
    )


# --------------------------------------------------------------------------- #
# Authentication
# --------------------------------------------------------------------------- #
@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: Session = Depends(get_db), next: str = "/"):
    from ..auth import optional_user

    if optional_user(request, db):
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "error": None,
            "next": _safe_next(next),
            "admin_email": settings.bootstrap_admin_email,
        },
    )


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    next: str = Form("/"),
    db: Session = Depends(get_db),
):
    allowed, retry_after = limiter.allow(f"login:{rate_limit_key(request)}", 12, 300)
    if not allowed:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "error": f"Too many attempts. Try again in {retry_after}s.",
                "next": _safe_next(next),
                "admin_email": settings.bootstrap_admin_email,
            },
            status_code=429,
        )

    user = db.execute(select(User).where(User.email == email.strip().lower())).scalar_one_or_none()
    if not user or not user.is_active or not verify_password(password, user.password_hash):
        if user:
            _audit(db, None, user.tenant_id, "auth.login_failed", request, detail=email)
            db.commit()
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "error": "Email or password is incorrect.",
                "next": _safe_next(next),
                "admin_email": settings.bootstrap_admin_email,
            },
            status_code=401,
        )

    token, csrf = create_session_token(user)
    user.last_login_at = utcnow()
    _audit(db, user, user.tenant_id, "auth.login", request, detail="Password + session cookie")
    db.commit()

    response = RedirectResponse(_safe_next(next), status_code=303)
    set_session_cookies(response, token, csrf)
    return response


@router.post("/logout")
def logout(
    request: Request,
    csrf_token: str = Form(""),
    user: User | None = Depends(optional_user),
    db: Session = Depends(get_db),
):
    if user is None:
        response = RedirectResponse("/login", status_code=303)
        clear_session_cookies(response)
        return response
    require_csrf(request, csrf_token)
    _audit(db, user, user.tenant_id, "auth.logout", request)
    db.commit()
    response = RedirectResponse("/login?msg=logged-out", status_code=303)
    clear_session_cookies(response)
    return response


# --------------------------------------------------------------------------- #
# Overview
# --------------------------------------------------------------------------- #
@router.get("/", response_class=HTMLResponse)
def overview_page(
    request: Request,
    hours: int = Query(default=24, ge=1, le=168),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    tenant = _tenant(db, user)
    data = cache.cached(
        f"overview:{tenant.id}:{hours}",
        ttl=8,
        producer=lambda: overview(db, tenant.id, hours=hours),
    )
    total_alerts = sum(data["severity_counts"].values())
    max_bucket = max((bucket["count"] for bucket in data["timeline"]), default=0) or 1
    context = base_context(
        request,
        user,
        tenant,
        active="overview",
        data=data,
        total_alerts=total_alerts,
        max_bucket=max_bucket,
        hours=hours,
        counts=alert_counts(db, tenant.id),
        messages=MESSAGES,
    )
    return templates.TemplateResponse(request, "overview.html", context)


# --------------------------------------------------------------------------- #
# Alerts
# --------------------------------------------------------------------------- #
@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(
    request: Request,
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    source: str | None = Query(default=None),
    q: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    tenant = _tenant(db, user)
    rows, total = list_alerts(
        db,
        tenant.id,
        severity=severity,
        status=status,
        source=source,
        query=q,
        page=page,
        page_size=settings.default_page_size,
    )
    pages = max(1, (total + settings.default_page_size - 1) // settings.default_page_size)
    context = base_context(
        request,
        user,
        tenant,
        active="alerts",
        alerts=[alert_to_dict(row) for row in rows],
        total=total,
        page=page,
        pages=pages,
        counts=alert_counts(db, tenant.id),
        filters={"severity": severity or "", "status": status or "", "source": source or "", "q": q or ""},
        severities=SEVERITIES,
        statuses=STATUSES,
        msg=MESSAGES.get(request.query_params.get("msg", ""), None),
    )
    return templates.TemplateResponse(request, "alerts.html", context)


@router.get("/alerts/{alert_id}", response_class=HTMLResponse)
def alert_detail_page(
    alert_id: str,
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    tenant = _tenant(db, user)
    alert = db.execute(
        select(Alert).where(Alert.id == alert_id).where(Alert.tenant_id == tenant.id)
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    related = db.execute(
        select(Alert)
        .where(Alert.tenant_id == tenant.id)
        .where(Alert.rule_id == alert.rule_id)
        .where(Alert.id != alert.id)
        .order_by(Alert.ts.desc())
        .limit(5)
    ).scalars().all()
    users = db.execute(
        select(User).where(User.tenant_id == tenant.id).where(User.is_active.is_(True))
    ).scalars().all()
    context = base_context(
        request,
        user,
        tenant,
        active="alerts",
        alert=alert,
        related=[alert_to_dict(row) for row in related],
        users=users,
        can_triage=(user.role in ("admin", "analyst")),
        msg=MESSAGES.get(request.query_params.get("msg", ""), None),
    )
    return templates.TemplateResponse(request, "alert_detail.html", context)


@router.post("/alerts/{alert_id}/triage")
def triage_alert(
    alert_id: str,
    request: Request,
    status: str = Form(""),
    assignee_id: str = Form(""),
    note: str = Form(""),
    csrf_token: str = Form(""),
    user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
):
    require_csrf(request, csrf_token)
    tenant = _tenant(db, user)
    alert = db.execute(
        select(Alert).where(Alert.id == alert_id).where(Alert.tenant_id == tenant.id)
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    changes = []
    if status in STATUSES and status != alert.status:
        alert.status = status
        changes.append(f"status={status}")
    if assignee_id == "":
        if alert.assignee_id:
            alert.assignee_id = None
            changes.append("unassigned")
    elif assignee_id:
        assignee = db.get(User, assignee_id)
        if assignee is None or assignee.tenant_id != tenant.id:
            raise HTTPException(status_code=400, detail="Invalid assignee")
        alert.assignee_id = assignee.id
        changes.append(f"assignee={assignee.email}")
    alert.last_seen = max(alert.last_seen, utcnow())

    if note.strip():
        db.add(
            AlertNote(
                alert_id=alert.id,
                tenant_id=tenant.id,
                user_id=user.id,
                author=user.name,
                body=note.strip()[:4000],
            )
        )
        changes.append("note added")

    _audit(
        db,
        user,
        tenant.id,
        "alert.triage",
        request,
        target=alert.id,
        detail=", ".join(changes) or "no-op",
    )
    db.commit()
    suffix = "noted" if note.strip() else "triaged"
    return RedirectResponse(f"/alerts/{alert.id}?msg={suffix}", status_code=303)


# --------------------------------------------------------------------------- #
# Inventory / detection content
# --------------------------------------------------------------------------- #
@router.get("/agents", response_class=HTMLResponse)
def agents_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    tenant = _tenant(db, user)
    rows = db.execute(
        select(Agent).where(Agent.tenant_id == tenant.id).order_by(Agent.name)
    ).scalars().all()
    context = base_context(
        request,
        user,
        tenant,
        active="agents",
        agents=[agent_to_dict(row) for row in rows],
        manager_host=settings.wazuh_api_url or "wazuh.manager:1514",
    )
    return templates.TemplateResponse(request, "agents.html", context)


@router.get("/detections", response_class=HTMLResponse)
def detections_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    tenant = _tenant(db, user)
    rules = rule_summary()
    mitre: dict[str, int] = {}
    for rule in rules:
        for technique in rule["mitre"]:
            mitre[technique] = mitre.get(technique, 0) + 1
    context = base_context(
        request,
        user,
        tenant,
        active="detections",
        rules=rules,
        mitre=sorted(mitre.items(), key=lambda item: item[0]),
    )
    return templates.TemplateResponse(request, "detections.html", context)


@router.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    tenant = _tenant(db, user)
    rows = db.execute(
        select(AuditLog)
        .where(AuditLog.tenant_id == tenant.id)
        .order_by(AuditLog.created_at.desc())
        .limit(100)
    ).scalars().all()
    context = base_context(request, user, tenant, active="audit", entries=rows)
    return templates.TemplateResponse(request, "audit.html", context)


# --------------------------------------------------------------------------- #
# Settings / tenant administration
# --------------------------------------------------------------------------- #
def _settings_context(request: Request, db: Session, user: User, tenant: Tenant, **extra):
    try:
        db_health = healthcheck()
    except Exception as exc:  # pragma: no cover
        db_health = {"database": f"error: {exc}", "dialect": "unknown"}
    indexer = cache.cached(
        "status:indexer",
        ttl=20,
        producer=lambda: IndexerClient().health(),
    )
    keys = db.execute(
        select(ApiKey).where(ApiKey.tenant_id == tenant.id).order_by(ApiKey.created_at.desc())
    ).scalars().all()
    members = db.execute(
        select(User).where(User.tenant_id == tenant.id).order_by(User.created_at)
    ).scalars().all()
    context = base_context(
        request,
        user,
        tenant,
        active="settings",
        db_health=db_health,
        indexer=indexer,
        cache_health=cache.ping(),
        api_keys=keys,
        members=members,
        usage=tenant_usage(db, tenant),
        endpoint=f"{settings.public_origin.rstrip('/')}/api/v1/ingest",
        wazuh_url=settings.wazuh_api_url,
        tenant_field=settings.indexer_tenant_field,
        rules_count=len(rule_summary()),
        messages=MESSAGES,
        **extra,
    )
    return context


@router.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    tenant = _tenant(db, user)
    context = _settings_context(request, db, user, tenant)
    context["msg"] = MESSAGES.get(request.query_params.get("msg", ""), None)
    return templates.TemplateResponse(request, "settings.html", context)


@router.post("/settings/sync")
def sync_settings(
    request: Request,
    csrf_token: str = Form(""),
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    require_csrf(request, csrf_token)
    tenant = _tenant(db, user)
    if not settings.indexer_enabled:
        return RedirectResponse("/settings?msg=sync-failed", status_code=303)
    inserted = sync_once(db, tenant, backfill_minutes=120)
    if settings.wazuh_api_url:
        sync_agents(db, tenant)
    health = IndexerClient().health()
    _audit(
        db,
        user,
        tenant.id,
        "wazuh.sync",
        request,
        target=settings.indexer_url,
        detail=f"inserted={inserted} status={health.get('status')}",
    )
    db.commit()
    status = "sync-done" if health.get("status") == "ok" else "sync-failed"
    return RedirectResponse(f"/settings?msg={status}", status_code=303)


@router.post("/settings/keys", response_class=HTMLResponse)
def create_key(
    request: Request,
    name: str = Form(...),
    csrf_token: str = Form(""),
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    require_csrf(request, csrf_token)
    tenant = _tenant(db, user)
    raw, prefix, digest = generate_api_key()
    key = ApiKey(
        tenant_id=tenant.id,
        name=name.strip()[:120] or "ingest",
        prefix=prefix,
        key_hash=digest,
        created_by=user.email,
    )
    db.add(key)
    _audit(db, user, tenant.id, "api_key.create", request, target=prefix, detail=name)
    db.commit()
    context = _settings_context(request, db, user, tenant, new_key=raw, new_key_name=key.name)
    context["msg"] = MESSAGES["key-created"]
    return templates.TemplateResponse(request, "settings.html", context, status_code=201)


@router.post("/settings/keys/{key_id}/revoke")
def revoke_key(
    key_id: str,
    request: Request,
    csrf_token: str = Form(""),
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    require_csrf(request, csrf_token)
    tenant = _tenant(db, user)
    key = db.execute(
        select(ApiKey).where(ApiKey.id == key_id).where(ApiKey.tenant_id == tenant.id)
    ).scalar_one_or_none()
    if key is None:
        raise HTTPException(status_code=404, detail="API key not found")
    key.revoked_at = utcnow()
    _audit(db, user, tenant.id, "api_key.revoke", request, target=key.prefix)
    db.commit()
    return RedirectResponse("/settings?msg=key-revoked", status_code=303)


@router.post("/settings/users", response_class=HTMLResponse)
def create_user(
    request: Request,
    name: str = Form(...),
    email: str = Form(...),
    role: str = Form("analyst"),
    password: str = Form(""),
    csrf_token: str = Form(""),
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    require_csrf(request, csrf_token)
    tenant = _tenant(db, user)
    email_clean = email.strip().lower()
    if role not in ROLE_CHOICES:
        raise HTTPException(status_code=400, detail="Invalid role")
    if "@" not in email_clean or len(email_clean) > 200:
        raise HTTPException(status_code=400, detail="Invalid email")
    generated = None
    raw_password = password
    if not raw_password:
        raw_password = secrets.token_urlsafe(12)
        generated = raw_password
    record = User(
        tenant_id=tenant.id,
        email=email_clean,
        name=name.strip()[:120] or email_clean,
        role=role,
        password_hash=hash_password(raw_password),
    )
    db.add(record)
    _audit(db, user, tenant.id, "user.create", request, target=email_clean, detail=f"role={role}")
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Email already exists") from exc
    context = _settings_context(
        request,
        db,
        user,
        tenant,
        new_user_password=generated,
        new_user_email=email_clean,
    )
    context["msg"] = MESSAGES["user-created"]
    return templates.TemplateResponse(request, "settings.html", context, status_code=201)
