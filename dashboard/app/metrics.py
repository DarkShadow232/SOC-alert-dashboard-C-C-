"""Prometheus metrics exposed at /metrics (scraped by the teaching demo too)."""

from __future__ import annotations

import re
import time

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

REQUEST_COUNT = Counter(
    "kestrel_http_requests_total",
    "HTTP requests served by the Kestrel dashboard",
    ["method", "path", "status"],
)
REQUEST_LATENCY = Histogram(
    "kestrel_http_request_duration_seconds",
    "Request latency",
    ["method", "path"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)
EVENTS_INGESTED = Counter(
    "kestrel_events_ingested_total", "Events accepted by the ingestion API", ["result"]
)
ALERTS_CREATED = Counter(
    "kestrel_alerts_created_total", "Alerts raised locally", ["severity", "rule_id"]
)
INDEXER_UP = Gauge("kestrel_indexer_up", "1 when the Wazuh indexer health check succeeds")

UUID_RE = re.compile(r"/[0-9a-f]{32}(?=/|$)")
ALERT_PATH_RE = re.compile(r"^/alerts/[0-9a-f]{32}")


def normalize_path(path: str) -> str:
    if path.startswith("/static/"):
        return "/static/*"
    collapsed = UUID_RE.sub("/{id}", path)
    return collapsed if len(collapsed) <= 80 else collapsed[:77] + "..."


def observe(method: str, path: str, status: int, seconds: float) -> None:
    label = normalize_path(path)
    REQUEST_COUNT.labels(method=method, path=label, status=str(status)).inc()
    REQUEST_LATENCY.labels(method=method, path=label).observe(seconds)


def render() -> tuple[bytes, str]:
    return generate_latest(), CONTENT_TYPE_LATEST


class Timer:
    def __enter__(self):
        self.start = time.perf_counter()
        return self

    def __exit__(self, *_exc):
        self.elapsed = time.perf_counter() - self.start
