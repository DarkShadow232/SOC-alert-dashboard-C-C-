"""Authentication, authorisation and CSRF helpers.

The project deliberately avoids heavyweight identity providers: users are stored
in PostgreSQL, passwords are hashed with PBKDF2-HMAC-SHA256 (standard library),
sessions are signed JWTs in an HttpOnly cookie, and machine ingestion uses
per-tenant API keys whose plaintext is never stored.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .db import get_db
from .models import ApiKey, User, utcnow

PASSWORD_ITERATIONS = 260_000
ROLE_ORDER = {"viewer": 1, "analyst": 2, "admin": 3}


# --------------------------------------------------------------------------- #
# Passwords
# --------------------------------------------------------------------------- #
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


# --------------------------------------------------------------------------- #
# Sessions (JWT cookie)
# --------------------------------------------------------------------------- #
def create_session_token(user: User) -> tuple[str, str]:
    now = datetime.now(UTC)
    csrf = secrets.token_urlsafe(24)
    payload = {
        "sub": user.id,
        "tid": user.tenant_id,
        "role": user.role,
        "email": user.email,
        "csrf": csrf,
        "iat": now,
        "exp": now + timedelta(minutes=settings.session_ttl_minutes),
        "iss": "kestrel-soc",
    }
    token = jwt.encode(payload, settings.secret_key, algorithm="HS256")
    return token, csrf


def decode_session_token(token: str) -> dict | None:
    try:
        return jwt.decode(
            token,
            settings.secret_key,
            algorithms=["HS256"],
            issuer="kestrel-soc",
            options={"require": ["exp", "sub", "tid"]},
        )
    except jwt.PyJWTError:
        return None


def set_session_cookies(response, token: str, csrf: str) -> None:
    max_age = settings.session_ttl_minutes * 60
    response.set_cookie(
        settings.session_cookie,
        token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        settings.csrf_cookie,
        csrf,
        max_age=max_age,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def clear_session_cookies(response) -> None:
    response.delete_cookie(settings.session_cookie, path="/")
    response.delete_cookie(settings.csrf_cookie, path="/")


def _extract_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header.split(" ", 1)[1].strip()
    return request.cookies.get(settings.session_cookie)


def optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    token = _extract_token(request)
    if not token:
        return None
    claims = decode_session_token(token)
    if not claims:
        return None
    user = db.get(User, claims["sub"])
    if not user or not user.is_active or user.tenant_id != claims["tid"]:
        return None
    request.state.user = user
    request.state.claims = claims
    return user


def require_user(user: User | None = Depends(optional_user)) -> User:
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_role(*roles: str):
    minimum = max(ROLE_ORDER.get(role, 99) for role in roles)

    def dependency(user: User = Depends(require_user)) -> User:
        if ROLE_ORDER.get(user.role, 0) < minimum:
            raise HTTPException(status_code=403, detail="Insufficient role")
        return user

    return dependency


def require_csrf(request: Request, submitted: str | None) -> None:
    claims = getattr(request.state, "claims", {}) or {}
    expected = claims.get("csrf", "")
    if not submitted or not expected or not hmac.compare_digest(str(submitted), str(expected)):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")


# --------------------------------------------------------------------------- #
# API keys (machine ingestion)
# --------------------------------------------------------------------------- #
def hash_api_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def generate_api_key() -> tuple[str, str, str]:
    raw = f"kst_live_{secrets.token_urlsafe(30)}"
    return raw, raw[:16], hash_api_key(raw)


def authenticate_api_key(db: Session, raw: str | None) -> ApiKey | None:
    if not raw:
        return None
    record = db.execute(select(ApiKey).where(ApiKey.key_hash == hash_api_key(raw))).scalar_one_or_none()
    if not record or record.revoked_at is not None:
        return None
    record.last_used_at = utcnow()
    return record


# --------------------------------------------------------------------------- #
# Request helpers / audit
# --------------------------------------------------------------------------- #
def client_ip(request: Request) -> str:
    if settings.trust_proxy:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def rate_limit_key(request: Request) -> str:
    return f"{client_ip(request)}"


def now_ts() -> float:
    return time.time()
