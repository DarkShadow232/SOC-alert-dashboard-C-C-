"""Read models and serialisers for the API and server-rendered UI."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .detection import SEVERITY_ORDER
from .models import Agent, Alert, Event, Tenant, User, utcnow

SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("open", "acknowledged", "closed")


def iso(dt: datetime | None) -> str | None:
    return (dt.isoformat(timespec="seconds") + "Z") if dt else None


def alert_to_dict(alert: Alert) -> dict[str, Any]:
    return {
        "id": alert.id,
        "timestamp": iso(alert.ts),
        "last_seen": iso(alert.last_seen),
        "severity": alert.severity,
        "level": alert.level,
        "rule_id": alert.rule_id,
        "rule_name": alert.rule_name,
        "mitre": alert.mitre or [],
        "src_ip": alert.src_ip,
        "username": alert.username,
        "host": alert.host,
        "status": alert.status,
        "source": alert.source,
        "occurrences": alert.occurrences,
        "detail": alert.detail,
        "recommendation": alert.recommendation,
        "assignee": alert.assignee.name if alert.assignee else None,
    }


def event_to_dict(event: Event) -> dict[str, Any]:
    return {
        "id": event.id,
        "timestamp": iso(event.ts),
        "received_at": iso(event.received_at),
        "source": event.source,
        "event_type": event.event_type,
        "outcome": event.outcome,
        "username": event.username,
        "src_ip": event.src_ip,
        "host": event.host,
        "message": event.message,
    }


def agent_to_dict(agent: Agent, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    lag = now - agent.last_seen
    status = "active" if lag <= timedelta(minutes=15) else "stale"
    return {
        "id": agent.id,
        "name": agent.name,
        "ip": agent.ip,
        "os": agent.os,
        "version": agent.version,
        "status": status,
        "last_seen": iso(agent.last_seen),
        "age_seconds": int(lag.total_seconds()),
    }


def user_to_dict(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "active": user.is_active,
        "last_login_at": iso(user.last_login_at),
    }


def _bucket_hour(ts: datetime) -> datetime:
    return ts.replace(minute=0, second=0, microsecond=0)


def overview(db: Session, tenant_id: str, hours: int = 24) -> dict[str, Any]:
    since = utcnow() - timedelta(hours=hours)

    alert_rows = db.execute(
        select(Alert)
        .where(Alert.tenant_id == tenant_id)
        .where(Alert.ts >= since)
        .order_by(Alert.ts.desc())
    ).scalars().all()

    open_count = sum(1 for alert in alert_rows if alert.status != "closed")
    critical_count = sum(
        1 for alert in alert_rows if alert.severity in ("critical", "high") and alert.status != "closed"
    )
    severity_counts = Counter(alert.severity for alert in alert_rows)
    status_counts = Counter(alert.status for alert in alert_rows)
    rule_counts = Counter(alert.rule_name for alert in alert_rows)
    mitre_counts: Counter[str] = Counter()
    for alert in alert_rows:
        for technique in alert.mitre or []:
            mitre_counts[str(technique)] += 1

    timeline_counts: Counter[datetime] = Counter()
    for alert in alert_rows:
        timeline_counts[_bucket_hour(alert.ts)] += 1
    end = _bucket_hour(utcnow())
    timeline = []
    for offset in range(hours - 1, -1, -1):
        bucket = end - timedelta(hours=offset)
        timeline.append({"ts": iso(bucket), "count": timeline_counts.get(bucket, 0)})

    events_24h = db.execute(
        select(func.count(Event.id)).where(Event.tenant_id == tenant_id).where(Event.ts >= since)
    ).scalar_one()

    top_sources = db.execute(
        select(Event.src_ip, func.count(Event.id).label("total"))
        .where(Event.tenant_id == tenant_id)
        .where(Event.ts >= since)
        .where(Event.src_ip.is_not(None))
        .group_by(Event.src_ip)
        .order_by(func.count(Event.id).desc())
        .limit(6)
    ).all()

    recent_alerts = db.execute(
        select(Alert)
        .where(Alert.tenant_id == tenant_id)
        .order_by(Alert.ts.desc())
        .limit(7)
    ).scalars().all()

    recent_events = db.execute(
        select(Event)
        .where(Event.tenant_id == tenant_id)
        .order_by(Event.ts.desc())
        .limit(6)
    ).scalars().all()

    agents = db.execute(select(Agent).where(Agent.tenant_id == tenant_id)).scalars().all()
    agents_online = sum(1 for agent in agents if (utcnow() - agent.last_seen) <= timedelta(minutes=15))

    acknowledged = [a for a in alert_rows if a.status == "acknowledged"]
    mean_ack_minutes = None
    if acknowledged:
        durations = [
            (alert.last_seen - alert.ts).total_seconds() / 60 for alert in acknowledged
        ]
        mean_ack_minutes = round(sum(durations) / len(durations), 1)

    return {
        "window_hours": hours,
        "kpis": {
            "open_alerts": open_count,
            "critical_alerts": critical_count,
            "events": int(events_24h),
            "agents_online": agents_online,
            "agents_total": len(agents),
            "mean_ack_minutes": mean_ack_minutes,
        },
        "severity_counts": {sev: int(severity_counts.get(sev, 0)) for sev in SEVERITIES},
        "status_counts": {status: int(status_counts.get(status, 0)) for status in STATUSES},
        "rule_counts": rule_counts.most_common(5),
        "mitre_counts": mitre_counts.most_common(6),
        "timeline": timeline,
        "top_sources": [
            {"ip": row[0], "count": int(row[1])} for row in top_sources if row[0]
        ],
        "recent_alerts": [alert_to_dict(a) for a in recent_alerts],
        "recent_events": [event_to_dict(e) for e in recent_events],
        "agents": [agent_to_dict(a) for a in agents],
    }


def list_alerts(
    db: Session,
    tenant_id: str,
    *,
    severity: str | None = None,
    status: str | None = None,
    source: str | None = None,
    query: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[Alert], int]:
    stmt = select(Alert).where(Alert.tenant_id == tenant_id)
    if severity in SEVERITIES:
        stmt = stmt.where(Alert.severity == severity)
    if status in STATUSES:
        stmt = stmt.where(Alert.status == status)
    if source in ("kestrel", "wazuh"):
        stmt = stmt.where(Alert.source == source)
    if query:
        needle = f"%{query.strip()[:120]}%"
        stmt = stmt.where(
            or_(
                Alert.rule_name.ilike(needle),
                Alert.src_ip.ilike(needle),
                Alert.username.ilike(needle),
                Alert.host.ilike(needle),
                Alert.rule_id.ilike(needle),
            )
        )
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    page = max(1, page)
    page_size = max(1, min(page_size, 100))
    rows = db.execute(
        stmt.order_by(Alert.ts.desc()).offset((page - 1) * page_size).limit(page_size)
    ).scalars().all()
    return rows, int(total)


def alert_counts(db: Session, tenant_id: str) -> dict[str, int]:
    rows = db.execute(
        select(Alert.severity, func.count(Alert.id))
        .where(Alert.tenant_id == tenant_id)
        .where(Alert.status != "closed")
        .group_by(Alert.severity)
    ).all()
    counts = {severity: 0 for severity in SEVERITIES}
    for severity, count in rows:
        counts[severity] = int(count)
    return counts


def tenant_usage(db: Session, tenant: Tenant) -> dict[str, Any]:
    since = utcnow() - timedelta(days=30)
    events = db.execute(
        select(func.count(Event.id)).where(Event.tenant_id == tenant.id).where(Event.ts >= since)
    ).scalar_one()
    alerts = db.execute(
        select(func.count(Alert.id)).where(Alert.tenant_id == tenant.id).where(Alert.ts >= since)
    ).scalar_one()
    users = db.execute(
        select(func.count(User.id)).where(User.tenant_id == tenant.id)
    ).scalar_one()
    return {
        "events_30d": int(events),
        "alerts_30d": int(alerts),
        "users": int(users),
        "retention_days": tenant.retention_days,
        "plan": tenant.plan,
    }


def severity_sort_key(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 99)
