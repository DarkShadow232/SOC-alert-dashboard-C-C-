from __future__ import annotations

from app.auth import (
    create_session_token,
    decode_session_token,
    generate_api_key,
    hash_api_key,
    hash_password,
    verify_password,
)


def test_password_hash_roundtrip():
    encoded = hash_password("correct horse battery staple")
    assert encoded.startswith("pbkdf2_sha256$")
    assert verify_password("correct horse battery staple", encoded)
    assert not verify_password("wrong password", encoded)
    assert not verify_password("x", "not-a-hash")


def test_session_token_claims(db):
    from sqlalchemy import select

    from app.models import User

    user = db.execute(select(User).where(User.role == "admin")).scalars().first()
    token, csrf = create_session_token(user)
    claims = decode_session_token(token)
    assert claims is not None
    assert claims["sub"] == user.id
    assert claims["tid"] == user.tenant_id
    assert claims["csrf"] == csrf
    assert decode_session_token(token + "tampered") is None


def test_api_key_is_only_stored_hashed():
    raw, prefix, digest = generate_api_key()
    assert raw.startswith("kst_live_")
    assert prefix == raw[:16]
    assert digest == hash_api_key(raw)
    assert digest != raw
