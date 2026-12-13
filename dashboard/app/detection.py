"""Data-driven detection engine.

Rules live in `app/rules/kestrel-rules.yml` so that a SOC engineer can tune
thresholds without touching Python. Every rule maps to a MITRE ATT&CK technique
and carries an analyst recommendation used by the dashboard.

Windows are evaluated against the event timestamp (not wall-clock time) so the
same engine can replay historical data for the demo and for tests. Replicas
share PostgreSQL, therefore detection state survives restarts and scales
horizontally without sticky sessions.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import settings
from .models import Alert, Event

SEVERITY_LEVEL = {"info": 2, "low": 4, "medium": 7, "high": 10, "critical": 13}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PRIVILEGED_USERS = {"root", "admin", "administrator", "sudo", "system"}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    type: str
    severity: str
    mitre: tuple[str, ...]
    description: str
    recommendation: str
    window_seconds: int = 60
    threshold: int = 5
    cooldown_seconds: int = 300
    lookback_seconds: int = 2_592_000
    hour_start: int = 0
    hour_end: int = 5
    usernames: tuple[str, ...] = ()
    enabled: bool = True


@lru_cache(maxsize=1)
def load_rules(path: str | None = None) -> tuple[Rule, ...]:
    rules_path = Path(path) if path else settings.rules_file
    if not rules_path.exists():
        return ()
    document = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or {}
    raw_rules = document.get("rules", document) if isinstance(document, dict) else document
    rules: list[Rule] = []
    for raw in raw_rules:
        if not raw.get("enabled", True):
            continue
        rules.append(
            Rule(
                id=str(raw["id"]),
                name=raw["name"],
                type=raw["type"],
                severity=raw.get("severity", "medium"),
                mitre=tuple(raw.get("mitre", [])),
                description=raw.get("description", ""),
                recommendation=raw.get("recommendation", ""),
                window_seconds=int(raw.get("window_seconds", 60)),
                threshold=int(raw.get("threshold", 5)),
                cooldown_seconds=int(raw.get("cooldown_seconds", 300)),
                lookback_seconds=int(raw.get("lookback_seconds", 2_592_000)),
                hour_start=int(raw.get("hour_start", 0)),
                hour_end=int(raw.get("hour_end", 5)),
                usernames=tuple(u.lower() for u in raw.get("usernames", [])),
                enabled=bool(raw.get("enabled", True)),
            )
        )
    return tuple(rules)


def _count_events(
    session: Session,
    event: Event,
    event_types: tuple[str, ...],
    window_seconds: int,
) -> int:
    start = event.ts.timestamp() - window_seconds
    stmt = (
        select(func.count(Event.id))
        .where(Event.tenant_id == event.tenant_id)
        .where(Event.ts >= _from_ts(start))
        .where(Event.ts <= event.ts)
        .where(Event.event_type.in_(event_types))
    )
    if event.src_ip:
        stmt = stmt.where(Event.src_ip == event.src_ip)
    return int(session.execute(stmt).scalar_one())


def _from_ts(value: float):
    from datetime import datetime

    return datetime.fromtimestamp(value, tz=UTC).replace(tzinfo=None)


def _condition(rule: Rule, session: Session, event: Event) -> tuple[bool, str] | None:
    """Return (matched, detail) or None when the event is irrelevant."""
    event_hour = event.ts.hour

    if rule.type == "failed_logins":
        if event.event_type != "login_failed":
            return None
        count = _count_events(session, event, ("login_failed",), rule.window_seconds)
        if count >= rule.threshold:
            return (
                True,
                f"{count} failed logins from {event.src_ip or 'unknown source'} "
                f"within {rule.window_seconds}s (threshold {rule.threshold}).",
            )
        return None

    if rule.type == "unusual_hour":
        if event.event_type != "login_success":
            return None
        if rule.hour_start <= event_hour < rule.hour_end:
            return (
                True,
                f"Successful login for '{event.username or 'unknown'}' at "
                f"{event_hour:02d}:{event.ts.minute:02d} UTC, inside the "
                f"{rule.hour_start:02d}:00-{rule.hour_end:02d}:00 UTC window.",
            )
        return None

    if rule.type == "request_spike":
        if not event.src_ip:
            return None
        count = _count_events(session, event, ("http_request",), rule.window_seconds)
        if count >= rule.threshold:
            return (
                True,
                f"{count} requests from {event.src_ip} within "
                f"{rule.window_seconds}s (threshold {rule.threshold}).",
            )
        return None

    if rule.type == "new_source":
        if event.event_type != "login_success" or not event.username or not event.src_ip:
            return None
        start = _from_ts(event.ts.timestamp() - rule.lookback_seconds)
        seen_this_ip = session.execute(
            select(func.count(Event.id))
            .where(Event.tenant_id == event.tenant_id)
            .where(Event.username == event.username)
            .where(Event.src_ip == event.src_ip)
            .where(Event.ts >= start)
            .where(Event.ts < event.ts)
        ).scalar_one()
        if int(seen_this_ip) > 0:
            # A returning address is expected behaviour, not a new source.
            return None
        previous = session.execute(
            select(func.count(Event.id))
            .where(Event.tenant_id == event.tenant_id)
            .where(Event.username == event.username)
            .where(Event.event_type == "login_success")
            .where(Event.ts >= start)
            .where(Event.ts < event.ts)
        ).scalar_one()
        if int(previous) > 0:
            return (
                True,
                f"First successful login for '{event.username}' from {event.src_ip} "
                f"in the last {rule.lookback_seconds // 86400} days.",
            )
        return None

    if rule.type == "privileged_login":
        if event.event_type != "login_success":
            return None
        usernames = rule.usernames or PRIVILEGED_USERS
        if (event.username or "").lower() in usernames:
            return (
                True,
                f"Successful login for privileged account '{event.username}' from "
                f"{event.src_ip or 'unknown source'}.",
            )
        return None

    return None


def _existing_alert(session: Session, rule: Rule, event: Event) -> Alert | None:
    cooldown_start = _from_ts(event.ts.timestamp() - rule.cooldown_seconds)
    stmt = (
        select(Alert)
        .where(Alert.tenant_id == event.tenant_id)
        .where(Alert.rule_id == rule.id)
        .where(Alert.ts >= cooldown_start)
        .order_by(Alert.ts.desc())
        .limit(1)
    )
    if event.src_ip:
        stmt = stmt.where(Alert.src_ip == event.src_ip)
    else:
        stmt = stmt.where(Alert.src_ip.is_(None))
    if event.username:
        stmt = stmt.where(Alert.username == event.username)
    return session.execute(stmt).scalar_one_or_none()


def evaluate_event(session: Session, event: Event) -> list[Alert]:
    """Evaluate all enabled rules and return alerts created or updated."""
    newly_raised: list[Alert] = []
    for rule in load_rules():
        outcome = _condition(rule, session, event)
        if not outcome:
            continue
        _, detail = outcome
        existing = _existing_alert(session, rule, event)
        if existing is not None:
            existing.occurrences += 1
            existing.last_seen = max(existing.last_seen, event.ts)
            existing.detail = detail
            if existing.status == "closed":
                existing.status = "open"
            session.add(existing)
            newly_raised.append(existing)
            continue

        alert = Alert(
            tenant_id=event.tenant_id,
            event_id=event.id,
            source="kestrel" if event.source != "wazuh" else "wazuh",
            ts=event.ts,
            last_seen=event.ts,
            severity=rule.severity,
            level=SEVERITY_LEVEL.get(rule.severity, 7),
            rule_id=rule.id,
            rule_name=rule.name,
            mitre=list(rule.mitre),
            src_ip=event.src_ip,
            username=event.username,
            host=event.host,
            status="open",
            detail=detail,
            recommendation=rule.recommendation,
            occurrences=1,
        )
        session.add(alert)
        session.flush()
        newly_raised.append(alert)
    return newly_raised


def rule_summary() -> list[dict[str, Any]]:
    def condition(rule: Rule) -> str:
        if rule.type == "failed_logins":
            return f"{rule.threshold}+ failed logins from one IP in {rule.window_seconds}s"
        if rule.type == "unusual_hour":
            return f"Successful login between {rule.hour_start:02d}:00 and {rule.hour_end:02d}:00 UTC"
        if rule.type == "request_spike":
            return f"{rule.threshold}+ HTTP requests from one IP in {rule.window_seconds}s"
        if rule.type == "new_source":
            return f"First success for a user from a new IP in {rule.lookback_seconds // 86400} days"
        if rule.type == "privileged_login":
            return "Successful login for a privileged account"
        return rule.description

    return [
        {
            "id": rule.id,
            "name": rule.name,
            "severity": rule.severity,
            "mitre": list(rule.mitre),
            "type": rule.type,
            "threshold": rule.threshold,
            "window_seconds": rule.window_seconds,
            "cooldown_seconds": rule.cooldown_seconds,
            "description": rule.description,
            "recommendation": rule.recommendation,
            "condition": condition(rule),
        }
        for rule in load_rules()
    ]
