"""Shared Jinja environment, filters and page context."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode

from fastapi import Request
from fastapi.templating import Jinja2Templates

from .config import settings
from .models import Tenant, User

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))


def _as_utc(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def fmt_dt(value: datetime | str | None, fmt: str = "%d %b %Y · %H:%M UTC") -> str:
    value = _as_utc(value)
    return value.strftime(fmt) if value else "—"


def fmt_ago(value: datetime | str | None) -> str:
    value = _as_utc(value)
    if not value:
        return "never"
    seconds = max(0, int((datetime.now(UTC) - value).total_seconds()))
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    if seconds < 86400:
        return f"{seconds // 3600}h ago"
    return f"{seconds // 86400}d ago"


def fmt_number(value) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)


def initials(name: str | None) -> str:
    if not name:
        return "KS"
    return "".join(part[0] for part in name.split()[:2]).upper()


def severity_label(value: str) -> str:
    return {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}.get(
        value, value.title()
    )


def query_string(request: Request, **overrides) -> str:
    params = {key: value for key, value in request.query_params.items() if value}
    params.update({key: value for key, value in overrides.items() if value not in (None, "")})
    for key, value in list(params.items()):
        if value in (None, ""):
            params.pop(key)
    return ("?" + urlencode(params)) if params else ""


templates.env.filters.update(
    {
        "dt": fmt_dt,
        "ago": fmt_ago,
        "number": fmt_number,
        "initials": initials,
        "severity_label": severity_label,
        "datetime": fmt_dt,
    }
)
templates.env.globals.update(
    {
        "app_name": settings.app_name,
        "version": settings.version,
        "demo_mode": settings.demo_mode,
        "query_string": query_string,
        "current_year": datetime.now(UTC).year,
    }
)


def base_context(
    request: Request,
    user: User | None,
    tenant: Tenant | None,
    *,
    active: str = "overview",
    **extra,
) -> dict:
    claims = getattr(request.state, "claims", {}) or {}
    context = {
        "request": request,
        "user": user,
        "tenant": tenant,
        "csrf": claims.get("csrf", ""),
        "active": active,
        "role": user.role if user else None,
        "nav": NAV,
    }
    context.update(extra)
    return context


NAV = [
    ("overview", "/", "Overview", "grid"),
    ("alerts", "/alerts", "Alerts", "bell"),
    ("agents", "/agents", "Agents", "server"),
    ("detections", "/detections", "Detections", "shield"),
    ("audit", "/audit", "Audit", "list"),
    ("settings", "/settings", "Settings", "sliders"),
]
