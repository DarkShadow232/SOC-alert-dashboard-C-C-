"""Idempotent bootstrap data.

`seed_all` runs at every process start. It creates the tenant, the initial
administrator, an optional analyst account and the machine ingestion key.
Operational data (alerts, events and agents) comes only from real Wazuh
telemetry and the ingestion API.
"""

from __future__ import annotations

import logging
import os
import secrets
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .auth import generate_api_key, hash_api_key, hash_password
from .config import settings
from .models import Agent, ApiKey, AuditLog, Tenant, User, utcnow

log = logging.getLogger("kestrel.seed")


def _ensure_tenant(db: Session, slug: str, name: str) -> Tenant:
    tenant = db.execute(select(Tenant).where(Tenant.slug == slug)).scalar_one_or_none()
    if tenant is None:
        tenant = Tenant(slug=slug, name=name, plan="community")
        db.add(tenant)
        db.flush()
        log.info("created tenant %s", slug)
    return tenant


def _ensure_user(
    db: Session, tenant: Tenant, email: str, name: str, role: str, password: str
) -> User | None:
    if not password:
        return None
    user = db.execute(select(User).where(User.email == email.lower())).scalar_one_or_none()
    if user is None:
        user = User(
            tenant_id=tenant.id,
            email=email.lower(),
            name=name,
            role=role,
            password_hash=hash_password(password),
        )
        db.add(user)
        db.flush()
        log.info("created %s user %s", role, email)
    return user


def _ensure_bootstrap_key(db: Session, tenant: Tenant) -> None:
    raw = settings.bootstrap_api_key.strip()
    if raw:
        digest = hash_api_key(raw)
        exists = db.execute(select(ApiKey).where(ApiKey.key_hash == digest)).scalar_one_or_none()
        if exists is None:
            db.add(
                ApiKey(
                    tenant_id=tenant.id,
                    name="bootstrap",
                    prefix=raw[:16],
                    key_hash=digest,
                    created_by="system",
                )
            )
        return

    key_file = Path("data/bootstrap-api-key.txt")
    exists = db.execute(
        select(ApiKey).where(ApiKey.tenant_id == tenant.id).where(ApiKey.name == "bootstrap")
    ).scalar_one_or_none()
    if exists is not None:
        return
    if key_file.exists():
        raw = key_file.read_text(encoding="utf-8").strip()
        if raw:
            db.add(
                ApiKey(
                    tenant_id=tenant.id,
                    name="bootstrap",
                    prefix=raw[:16],
                    key_hash=hash_api_key(raw),
                    created_by="system",
                )
            )
            return
    raw, prefix, digest = generate_api_key()
    db.add(
        ApiKey(
            tenant_id=tenant.id,
            name="bootstrap",
            prefix=prefix,
            key_hash=digest,
            created_by="system",
        )
    )
    try:
        key_file.parent.mkdir(parents=True, exist_ok=True)
        key_file.write_text(raw + "\n", encoding="utf-8")
        os.chmod(key_file, 0o600)
        log.warning("generated bootstrap API key and stored it in %s (mode 600)", key_file)
    except OSError as exc:
        # Read-only container root: the key still exists in the database, but
        # the operator must set KESTREL_BOOTSTRAP_API_KEY to know its value.
        log.warning("could not persist bootstrap key file (%s); set KESTREL_BOOTSTRAP_API_KEY", exc)


def upsert_agent(
    db: Session,
    tenant_id: str,
    host: str,
    ip: str | None = None,
    *,
    os_name: str | None = None,
    version: str | None = None,
    status: str = "active",
    last_seen: datetime | None = None,
) -> Agent:
    """Create or refresh an agent row from real telemetry/inventory."""
    seen = last_seen or utcnow()
    agent = db.execute(
        select(Agent).where(Agent.tenant_id == tenant_id).where(Agent.name == host)
    ).scalar_one_or_none()
    if agent is None:
        agent = Agent(
            tenant_id=tenant_id,
            name=host,
            ip=ip,
            os=os_name or "Linux (reported)",
            version=version or settings.version,
            status=status,
            last_seen=seen,
        )
        db.add(agent)
        db.flush()
    else:
        agent.last_seen = seen
        agent.status = status
        if ip:
            agent.ip = ip
        if os_name:
            agent.os = os_name
        if version:
            agent.version = version
    return agent


def seed_all(db: Session) -> None:
    try:
        tenant = _ensure_tenant(db, settings.bootstrap_tenant_slug, settings.bootstrap_tenant)
        _ensure_user(
            db,
            tenant,
            settings.bootstrap_admin_email,
            "Dana Whitfield",
            "admin",
            settings.bootstrap_admin_password,
        )
        _ensure_user(
            db,
            tenant,
            settings.bootstrap_analyst_email,
            "Maya Haddad",
            "analyst",
            settings.bootstrap_analyst_password,
        )
        _ensure_bootstrap_key(db, tenant)
        db.add(
            AuditLog(
                tenant_id=tenant.id,
                user_id=None,
                actor="system",
                action="platform.bootstrap",
                target=tenant.slug,
                detail="Schema and bootstrap identity ensured.",
            )
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        log.info("bootstrap already completed by another replica")
    except Exception:  # pragma: no cover - startup must not crash on optional data
        db.rollback()
        log.exception("bootstrap failed")
        raise


def generate_bootstrap_key_file() -> str:
    """Utility used by tests/scripts; returns a fresh key without persisting it."""
    return f"kst_live_{secrets.token_urlsafe(30)}"
