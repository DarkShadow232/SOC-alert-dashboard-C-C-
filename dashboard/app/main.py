"""Kestrel SOC dashboard application entry point.

Run locally:
    uvicorn app.main:app --reload

The same image serves the VM, Compose, Kubernetes and hybrid stages.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select

from . import metrics
from .config import settings
from .db import SessionLocal, healthcheck, init_db
from .indexer import sync_agents, sync_on_start, sync_once
from .routes import api as api_routes
from .routes import ui as ui_routes
from .web import base_context, templates

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)-7s %(name)s :: %(message)s",
)
log = logging.getLogger("kestrel")

POLL_TASK: asyncio.Task | None = None


async def _indexer_poll_loop() -> None:
    from .models import Tenant

    # Initial import in a worker thread so startup remains fast.
    try:
        await asyncio.to_thread(sync_on_start)
    except Exception:  # pragma: no cover - integration is optional
        log.exception("initial Wazuh import failed")

    while True:
        await asyncio.sleep(max(10, settings.indexer_poll_seconds))
        try:
            def _cycle() -> int:
                with SessionLocal() as db:
                    tenant = db.execute(
                        select(Tenant).where(Tenant.slug == settings.bootstrap_tenant_slug)
                    ).scalar_one_or_none()
                    if tenant is None:
                        return 0
                    inserted = sync_once(
                        db, tenant, backfill_minutes=max(10, settings.indexer_poll_seconds // 30)
                    )
                    if settings.wazuh_api_url:
                        sync_agents(db, tenant)
                    return inserted

            inserted = await asyncio.to_thread(_cycle)
            if inserted:
                log.info("Wazuh poll imported %s alerts", inserted)
        except Exception:  # pragma: no cover
            log.exception("Wazuh poll cycle failed")


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("starting %s %s (%s)", settings.app_name, settings.version, settings.environment)
    init_db()
    global POLL_TASK
    if settings.indexer_enabled or settings.wazuh_api_url:
        POLL_TASK = asyncio.create_task(_indexer_poll_loop())
    yield
    if POLL_TASK:
        POLL_TASK.cancel()
        try:
            await POLL_TASK
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title=f"{settings.app_name} API",
    version=settings.version,
    description=(
        "SaaS-style SOC alert dashboard: multi-tenant ingestion, detection rules, "
        "Wazuh integration, triage workflow and Prometheus metrics."
    ),
    docs_url="/api/docs",
    redoc_url=None,
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)


# --------------------------------------------------------------------------- #
# Middleware
# --------------------------------------------------------------------------- #
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
CSP = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _host_of(value: str) -> str:
    parsed = urlsplit(value)
    return (parsed.hostname or "").lower()


def _origin_allowed(request: Request) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        return True
    allowed_hosts = {_host_of(settings.public_origin), (request.url.hostname or "").lower()}
    host = request.headers.get("host", "").split(":")[0].lower()
    if host:
        allowed_hosts.add(host)
    return _host_of(origin) in allowed_hosts


@app.middleware("http")
async def observability_and_guard(request: Request, call_next):
    request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:16]
    start = time.perf_counter()

    if request.method in UNSAFE_METHODS and not _origin_allowed(request):
        return JSONResponse({"detail": "Cross-origin request blocked"}, status_code=403)

    response: Response
    try:
        response = await call_next(request)
    except Exception:
        log.exception("unhandled error on %s %s", request.method, request.url.path)
        raise
    elapsed = time.perf_counter() - start

    route = request.scope.get("route")
    path = getattr(route, "path", request.url.path)
    metrics.observe(request.method, path, response.status_code, elapsed)

    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = CSP
    if settings.cookie_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "public, max-age=86400"
    return response


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
def _wants_html(request: Request) -> bool:
    return not request.url.path.startswith("/api/") and (
        "text/html" in request.headers.get("accept", "")
    )


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    if exc.status_code == 401 and not request.url.path.startswith("/api/"):
        target = request.url.path
        if request.url.query:
            target += f"?{request.url.query}"
        return RedirectResponse(f"/login?next={target}", status_code=303)
    if _wants_html(request):
        user = getattr(request.state, "user", None)
        tenant = None
        if user:
            tenant = user.tenant
        context = base_context(
            request,
            user,
            tenant,
            active="",
            status_code=exc.status_code,
            message=str(exc.detail),
        )
        return templates.TemplateResponse(
            request, "error.html", context, status_code=exc.status_code
        )
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)


# --------------------------------------------------------------------------- #
# Routers and operational endpoints
# --------------------------------------------------------------------------- #
app.include_router(ui_routes.router)
app.include_router(api_routes.router)
app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok", "service": "kestrel-dashboard", "version": settings.version}


@app.get("/readyz", include_in_schema=False)
def readyz():
    try:
        db = healthcheck()
    except Exception as exc:
        return JSONResponse(
            {"status": "degraded", "database": str(exc)[:200]}, status_code=503
        )
    return {"status": "ready", "database": db, "version": settings.version}


@app.get("/metrics", include_in_schema=False)
def prometheus_metrics():
    body, content_type = metrics.render()
    return Response(content=body, media_type=content_type)


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return RedirectResponse("/static/img/favicon.svg", status_code=307)


@app.get("/robots.txt", include_in_schema=False)
def robots():
    return Response("User-agent: *\nDisallow: /\n", media_type="text/plain")
