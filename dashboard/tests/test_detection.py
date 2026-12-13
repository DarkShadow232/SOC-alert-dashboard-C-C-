from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select

from app.detection import evaluate_event, load_rules
from app.models import Alert, Event


def add_event(db, tenant, ts, event_type, *, ip="203.0.113.50", username="tester", host="test-host"):
    event = Event(
        tenant_id=tenant.id,
        ts=ts,
        event_type=event_type,
        username=username,
        src_ip=ip,
        host=host,
        source="test",
        raw={"test": True},
    )
    db.add(event)
    db.flush()
    raised = evaluate_event(db, event)
    db.commit()
    return raised


def test_rules_ship_with_the_application():
    rules = load_rules()
    assert len(rules) == 5
    assert {rule.id for rule in rules} == {"KST-001", "KST-002", "KST-003", "KST-004", "KST-005"}
    assert all(rule.mitre for rule in rules)


def test_brute_force_requires_threshold_and_coalesces(db, tenant):
    start = datetime(2026, 1, 10, 10, 0, 0)
    for index in range(4):
        raised = add_event(db, tenant, start + timedelta(seconds=5 * index), "login_failed")
        assert not [alert for alert in raised if alert.rule_id == "KST-001"]

    fifth = add_event(db, tenant, start + timedelta(seconds=20), "login_failed")
    matches = [alert for alert in fifth if alert.rule_id == "KST-001"]
    assert len(matches) == 1
    assert matches[0].severity == "high"
    assert matches[0].occurrences == 1

    sixth = add_event(db, tenant, start + timedelta(seconds=25), "login_failed")
    same = [alert for alert in sixth if alert.rule_id == "KST-001"]
    assert len(same) == 1
    assert same[0].id == matches[0].id
    assert same[0].occurrences == 2

    total = db.execute(
        select(Alert).where(Alert.tenant_id == tenant.id).where(Alert.rule_id == "KST-001")
    ).scalars().all()
    assert len(total) == 1


def test_unusual_hour_login(db, tenant):
    raised = add_event(
        db,
        tenant,
        datetime(2026, 1, 10, 2, 30, 0),
        "login_success",
        ip="198.51.100.23",
        username="maya",
    )
    assert any(alert.rule_id == "KST-002" for alert in raised)


def test_request_spike(db, tenant):
    start = datetime(2026, 1, 10, 12, 0, 0)
    raised = []
    for index in range(40):
        raised = add_event(db, tenant, start + timedelta(seconds=index), "http_request")
    assert any(alert.rule_id == "KST-003" for alert in raised)


def test_new_source_requires_prior_history(db, tenant):
    first = add_event(
        db, tenant, datetime(2026, 1, 10, 10, 0), "login_success", ip="203.0.113.10", username="omar"
    )
    assert not [alert for alert in first if alert.rule_id == "KST-004"]

    second = add_event(
        db, tenant, datetime(2026, 1, 10, 11, 0), "login_success", ip="203.0.113.11", username="omar"
    )
    assert any(alert.rule_id == "KST-004" for alert in second)

    # Returning to the same address is normal; do not raise again.
    third = add_event(
        db, tenant, datetime(2026, 1, 10, 12, 0), "login_success", ip="203.0.113.11", username="omar"
    )
    assert not [alert for alert in third if alert.rule_id == "KST-004"]


def test_privileged_login(db, tenant):
    raised = add_event(
        db, tenant, datetime(2026, 1, 10, 10, 15), "login_success", ip="203.0.113.12", username="root"
    )
    assert any(alert.rule_id == "KST-005" and alert.severity == "high" for alert in raised)
