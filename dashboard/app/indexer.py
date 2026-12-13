"""Read-only Wazuh indexer integration.

The dashboard never writes to the Wazuh indexer. It authenticates with a
read-only account (the lab bootstrap uses `admin` for simplicity, production
should use a dedicated role) and materialises alerts into PostgreSQL so the UI
can join them with triage state, notes and tenant metadata.

Polling is idempotent and protected by a PostgreSQL advisory lock, which makes
it safe to run the dashboard as multiple replicas.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import settings
from .db import SessionLocal, engine
from .models import Alert, Tenant, utcnow
from .seed import upsert_agent

log = logging.getLogger("kestrel.indexer")

LEVEL_SEVERITY = ((12, "critical"), (9, "high"), (6, "medium"), (3, "low"), (0, "info"))
RECOMMENDATIONS = {
    "critical": "Isolate the affected host, preserve evidence and escalate to incident response.",
    "high": "Validate the detection, contain the source and review host activity for persistence.",
    "medium": "Confirm the activity with the asset owner and tune the rule if it is noisy.",
    "low": "Record the finding; correlate with other events before closing.",
    "info": "No action required; retained for audit and correlation.",
}


class IndexerUnavailable(RuntimeError):
    pass


def severity_for_level(level: int) -> str:
    for threshold, severity in LEVEL_SEVERITY:
        if level >= threshold:
            return severity
    return "info"


def _nested(source: dict, dotted: str) -> Any:
    if dotted in source:
        return source[dotted]
    node: Any = source
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _parse_ts(value: Any) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            parsed = datetime.now(UTC)
    else:
        parsed = datetime.now(UTC)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


class IndexerClient:
    def __init__(self) -> None:
        self.base_url = settings.indexer_url.rstrip("/")
        self.timeout = settings.indexer_timeout_seconds

    def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        if not self.base_url:
            raise IndexerUnavailable("KESTREL_INDEXER_URL is not configured")
        with httpx.Client(
            base_url=self.base_url,
            auth=(settings.indexer_username, settings.indexer_password),
            verify=settings.indexer_verify_tls,
            timeout=self.timeout,
        ) as client:
            response = client.request(method, path, **kwargs)
        response.raise_for_status()
        return response

    def health(self) -> dict[str, Any]:
        if not settings.indexer_enabled:
            return {"status": "disabled", "url": None}
        try:
            with httpx.Client(
                base_url=self.base_url,
                auth=(settings.indexer_username, settings.indexer_password),
                verify=settings.indexer_verify_tls,
                timeout=min(self.timeout, 2.5),
            ) as client:
                payload = client.get("/_cluster/health").json()
                info = client.get("/").json()
            return {
                "status": "ok",
                "cluster": payload.get("cluster_name"),
                "state": payload.get("status"),
                "version": (info.get("version") or {}).get("number"),
                "url": self.base_url,
            }
        except Exception as exc:
            return {"status": "unavailable", "error": str(exc)[:200], "url": self.base_url}

    def recent_documents(self, since: datetime, size: int = 100) -> list[dict[str, Any]]:
        stamp = since.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z")
        body = {
            "size": size,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"range": {"@timestamp": {"gte": stamp}}},
        }
        payload = self._request(
            "POST", f"/{settings.indexer_alerts_index}/_search", json=body
        ).json()
        return payload.get("hits", {}).get("hits", []) or []


def normalize_document(document: dict[str, Any]) -> dict[str, Any]:
    source = document.get("_source", {}) or {}
    rule = source.get("rule", {}) or {}
    agent = source.get("agent", {}) or {}
    data = source.get("data", {}) or {}
    level = int(rule.get("level", 3) or 3)
    severity = severity_for_level(level)
    mitre = rule.get("mitre", {}) or {}
    technique_ids = mitre.get("id") if isinstance(mitre, dict) else mitre
    if isinstance(technique_ids, str):
        technique_ids = [technique_ids]
    src_ip = (
        data.get("srcip")
        or data.get("src_ip")
        or source.get("src_ip")
        or (source.get("source") or {}).get("ip")
    )
    username = data.get("dstuser") or data.get("srcuser") or source.get("user")
    full_log = source.get("full_log") or source.get("message") or ""
    detail = rule.get("description") or "Wazuh alert"
    if full_log:
        detail = f"{detail}. {str(full_log)[:280]}"
    # The configured path wins; agent JSON decoded by Wazuh lands under data.*,
    # so fall back through the common locations before using the default tenant.
    tenant_field = None
    for path in (settings.indexer_tenant_field, "data.kestrel.tenant", "data.tenant", "tenant"):
        tenant_field = _nested(source, path)
        if isinstance(tenant_field, str) and tenant_field:
            break
    if not isinstance(tenant_field, str):
        tenant_field = None
    return {
        "doc_id": str(document.get("_id", "")) or None,
        "ts": _parse_ts(source.get("@timestamp") or source.get("timestamp")),
        "rule_id": str(rule.get("id", "wazuh")),
        "rule_name": str(rule.get("description", "Wazuh alert"))[:200],
        "level": level,
        "severity": severity,
        "mitre": technique_ids or [],
        "src_ip": src_ip,
        "username": username,
        "host": agent.get("name") or agent.get("id"),
        "agent_ip": agent.get("ip"),
        "tenant": tenant_field if isinstance(tenant_field, str) else None,
        "detail": detail[:1000],
        "recommendation": RECOMMENDATIONS.get(severity, ""),
    }


def sync_once(db: Session, default_tenant: Tenant, backfill_minutes: int = 30) -> int:
    """Pull recent Wazuh alerts into the local alert table. Returns inserts."""
    if not settings.indexer_enabled:
        return 0

    lock_acquired = False
    if engine.dialect.name == "postgresql":
        lock_acquired = bool(
            db.execute(text("SELECT pg_try_advisory_lock(623195711)")).scalar()
        )
        if not lock_acquired:
            # Another replica is already importing; skip this cycle.
            return 0

    since = utcnow() - timedelta(minutes=backfill_minutes)
    try:
        client = IndexerClient()
        documents = client.recent_documents(since)
        if not documents:
            return 0

        tenants = {
            tenant.slug: tenant
            for tenant in db.execute(select(Tenant)).scalars().all()
        }
        existing_ids = set(
            db.execute(
                select(Alert.wazuh_doc_id).where(
                    Alert.wazuh_doc_id.in_([str(d.get("_id")) for d in documents])
                )
            ).scalars()
        )

        inserted = 0
        for document in documents:
            normalized = normalize_document(document)
            doc_id = normalized["doc_id"]
            if not doc_id or doc_id in existing_ids:
                continue
            tenant = tenants.get(normalized["tenant"] or "", default_tenant)
            alert = Alert(
                tenant_id=tenant.id,
                wazuh_doc_id=doc_id,
                source="wazuh",
                ts=normalized["ts"],
                last_seen=normalized["ts"],
                severity=normalized["severity"],
                level=normalized["level"],
                rule_id=normalized["rule_id"],
                rule_name=normalized["rule_name"],
                mitre=normalized["mitre"],
                src_ip=normalized["src_ip"],
                username=normalized["username"],
                host=normalized["host"],
                status="open",
                detail=normalized["detail"],
                recommendation=normalized["recommendation"],
                occurrences=1,
            )
            db.add(alert)
            if normalized["host"]:
                upsert_agent(db, tenant.id, normalized["host"], normalized["agent_ip"])
            existing_ids.add(doc_id)
            inserted += 1
        db.commit()
        if inserted:
            log.info("imported %s Wazuh alerts", inserted)
        return inserted
    except (httpx.HTTPError, IndexerUnavailable) as exc:
        db.rollback()
        log.warning("indexer poll failed: %s", exc)
        return 0
    except IntegrityError:
        db.rollback()
        log.info("another replica imported the same Wazuh documents")
        return 0
    finally:
        if lock_acquired:
            try:
                db.execute(text("SELECT pg_advisory_unlock(623195711)"))
                db.commit()
            except Exception:
                db.rollback()


def sync_on_start() -> int:
    if not settings.indexer_enabled:
        return 0
    with SessionLocal() as db:
        tenant = db.execute(
            select(Tenant).where(Tenant.slug == settings.bootstrap_tenant_slug)
        ).scalar_one_or_none()
        if tenant is None:
            return 0
        return sync_once(db, tenant, backfill_minutes=720)
