"""Idempotent bootstrap and synthetic demo data.

`seed_all` runs at every process start. It creates the tenant, the initial
administrator, an optional analyst account, the machine ingestion key and
(two) demo tenants. Synthetic activity is generated only once, when the
primary tenant has no events, and is safe to run on the TEST-NET ranges.
"""

from __future__ import annotations

import logging
import os
import random
import secrets
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .auth import generate_api_key, hash_api_key, hash_password
from .config import settings
from .detection import evaluate_event
from .models import Agent, Alert, AlertNote, ApiKey, AuditLog, Event, Tenant, User, utcnow

log = logging.getLogger("kestrel.seed")

DOC_IPS = ["203.0.113.10", "203.0.113.24", "198.51.100.15", "198.51.100.23", "192.0.2.50"]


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


def _ensure_agent(
    db: Session, tenant: Tenant, name: str, host_ip: str, os_name: str, status: str = "active"
) -> Agent:
    agent = db.execute(
        select(Agent).where(Agent.tenant_id == tenant.id).where(Agent.name == name)
    ).scalar_one_or_none()
    if agent is None:
        agent = Agent(
            tenant_id=tenant.id,
            name=name,
            ip=host_ip,
            os=os_name,
            version=settings.version,
            status=status,
            last_seen=utcnow(),
        )
        db.add(agent)
        db.flush()
    return agent


def upsert_agent(db: Session, tenant_id: str, host: str, ip: str | None = None) -> Agent:
    agent = db.execute(
        select(Agent).where(Agent.tenant_id == tenant_id).where(Agent.name == host)
    ).scalar_one_or_none()
    if agent is None:
        agent = Agent(
            tenant_id=tenant_id,
            name=host,
            ip=ip,
            os="Linux (reported)",
            version=settings.version,
            status="active",
            last_seen=utcnow(),
        )
        db.add(agent)
        db.flush()
    else:
        agent.last_seen = utcnow()
        agent.status = "active"
        if ip:
            agent.ip = ip
    return agent


# --------------------------------------------------------------------------- #
# Synthetic demo activity
# --------------------------------------------------------------------------- #
def _event(
    db: Session,
    tenant: Tenant,
    ts: datetime,
    event_type: str,
    username: str | None,
    src_ip: str | None,
    host: str,
    source: str = "demo",
    message: str | None = None,
    outcome: str | None = None,
) -> None:
    event = Event(
        tenant_id=tenant.id,
        ts=ts,
        received_at=utcnow(),
        source=source,
        event_type=event_type,
        outcome=outcome,
        username=username,
        src_ip=src_ip,
        host=host,
        message=message,
        raw={"synthetic": True, "tenant": tenant.slug},
    )
    db.add(event)
    db.flush()
    evaluate_event(db, event)


def _demo_activity(db: Session, tenant: Tenant) -> int:
    existing = db.execute(
        select(func.count(Event.id)).where(Event.tenant_id == tenant.id)
    ).scalar_one()
    if existing:
        return 0

    rng = random.Random(1337)
    now = utcnow()
    users = ["maya", "omar", "sara", "liam", "noah"]
    hosts = ["kestrel-client", "kestrel-server"]
    timeline: list[tuple[datetime, str, str | None, str | None, str | None, str]] = []

    def business_hours(moment: datetime) -> datetime:
        """Keep benign logins out of the quiet-hours rule window (00:00-05:00)."""
        if 0 <= moment.hour < 5:
            return moment - timedelta(hours=6)
        return moment

    # Benign baseline traffic over the last 48 hours.
    for _ in range(260):
        minutes = rng.randint(5, 48 * 60)
        src = rng.choice(DOC_IPS + ["203.0.113.77", "203.0.113.88"])
        timeline.append(
            (now - timedelta(minutes=minutes), "http_request", None, src, None, "GET /dashboard 200")
        )
    for _ in range(110):
        minutes = rng.randint(5, 48 * 60)
        src = rng.choice(DOC_IPS + ["203.0.113.77", "203.0.113.88"])
        outcome = "success" if rng.random() > 0.18 else "failure"
        etype = "login_success" if outcome == "success" else "login_failed"
        timeline.append(
            (
                business_hours(now - timedelta(minutes=minutes)),
                etype,
                rng.choice(users),
                src,
                None,
                "SSH authentication",
            )
        )

    # Scenario 1: brute force (six failures inside 45 seconds).
    burst_start = now - timedelta(hours=3)
    for index in range(6):
        timeline.append(
            (
                burst_start + timedelta(seconds=7 * index),
                "login_failed",
                "sara",
                "203.0.113.66",
                None,
                "Invalid password for user sara",
            )
        )

    # Scenario 2: quiet-hours success for an existing user.
    quiet = (now - timedelta(days=1)).replace(hour=2, minute=14, second=0, microsecond=0)
    if quiet > now:
        quiet -= timedelta(days=1)
    timeline.append((quiet, "login_success", "maya", "198.51.100.23", None, "SSH login accepted"))

    # Scenario 3: request spike (45 requests in 30 seconds).
    spike_start = now - timedelta(hours=1)
    for index in range(45):
        timeline.append(
            (
                spike_start + timedelta(seconds=index // 2),
                "http_request",
                None,
                "203.0.113.90",
                None,
                "GET /api/v1/alerts 200",
            )
        )

    # Scenario 4: new source address for a known user.
    timeline.append(
        (
            now - timedelta(hours=2),
            "login_success",
            "omar",
            "2001:db8:beef::44",
            None,
            "Login from previously unseen address",
        )
    )

    # Scenario 5: privileged login.
    timeline.append(
        (
            now - timedelta(minutes=35),
            "login_success",
            "root",
            "198.51.100.77",
            "kestrel-server",
            "root login via console",
        )
    )

    timeline.sort(key=lambda item: item[0])
    for ts, etype, username, src_ip, host, message in timeline:
        _event(
            db,
            tenant,
            ts,
            etype,
            username,
            src_ip,
            host or rng.choice(hosts),
            message=message,
            outcome="success" if etype == "login_success" else None,
        )

    db.flush()
    # Triage one low-severity alert so the demo shows a realistic workflow.
    first_low = db.execute(
        select(Alert)
        .where(Alert.tenant_id == tenant.id)
        .where(Alert.severity == "low")
        .order_by(Alert.ts.desc())
        .limit(1)
    ).scalar_one_or_none()
    admin = db.execute(
        select(User).where(User.tenant_id == tenant.id).where(User.role == "admin")
    ).scalar_one_or_none()
    if first_low and admin:
        first_low.status = "acknowledged"
        first_low.assignee_id = admin.id
        db.add(
            AlertNote(
                alert_id=first_low.id,
                tenant_id=tenant.id,
                user_id=admin.id,
                author=admin.name,
                body="Verified with the account owner: expected travel login. Closing after monitoring.",
            )
        )
    return len(timeline)


def seed_all(db: Session) -> None:
    try:
        tenant = _ensure_tenant(db, settings.bootstrap_tenant_slug, settings.bootstrap_tenant)
        admin = _ensure_user(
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
        _ensure_agent(db, tenant, "kestrel-client", "192.168.56.10", "Ubuntu 22.04 LTS")
        _ensure_agent(db, tenant, "kestrel-server", "192.168.56.20", "Ubuntu 22.04 LTS")

        if settings.demo_mode and settings.seed_demo_tenants:
            _ensure_tenant(db, "northwind-demo", "Northwind Demo (isolated tenant)")
            _ensure_tenant(db, "acme-demo", "Acme Demo (isolated tenant)")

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

        if settings.demo_mode and settings.demo_seed:
            count = _demo_activity(db, tenant)
            if count:
                db.add(
                    AuditLog(
                        tenant_id=tenant.id,
                        user_id=admin.id if admin else None,
                        actor="system",
                        action="demo.seed",
                        target=tenant.slug,
                        detail=f"Inserted {count} synthetic events on TEST-NET ranges.",
                    )
                )
            db.commit()
            if count:
                log.info("seeded %s synthetic events", count)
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
