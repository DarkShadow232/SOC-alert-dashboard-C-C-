"""Runtime configuration for the Kestrel SOC dashboard.

Every setting can be supplied through the environment or a `.env` file.
Defaults are safe for local development; deployments should provide real
secrets through Docker secrets, Kubernetes Secrets or a systemd EnvironmentFile.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="KESTREL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Brand / runtime
    app_name: str = "Kestrel SOC"
    version: str = "1.0.0"
    environment: str = "development"
    public_origin: str = "http://localhost:8080"
    log_level: str = "INFO"
    demo_mode: bool = True
    demo_seed: bool = True

    # Security
    secret_key: str = "dev-only-insecure-secret-change-me"
    session_cookie: str = "kestrel_session"
    csrf_cookie: str = "kestrel_csrf"
    session_ttl_minutes: int = 480
    secure_cookies: bool = False
    trust_proxy: bool = True

    # Persistence
    database_url: str = "sqlite:///./data/kestrel.db"
    redis_url: str = ""

    # Wazuh indexer
    indexer_url: str = ""
    indexer_username: str = "admin"
    indexer_password: str = ""
    indexer_verify_tls: bool = False
    indexer_alerts_index: str = "wazuh-alerts-*"
    indexer_poll_seconds: int = 45
    indexer_tenant_field: str = "data.tenant"
    indexer_timeout_seconds: float = 8.0

    # Wazuh manager API (optional, informational)
    wazuh_api_url: str = ""
    wazuh_api_username: str = "wazuh-wui"
    wazuh_api_password: str = ""

    # Bootstrap
    bootstrap_tenant: str = "Kestrel Labs"
    bootstrap_tenant_slug: str = "kestrel-labs"
    bootstrap_admin_email: str = "admin@kestrel.local"
    bootstrap_admin_password: str = "ChangeMe123!"
    bootstrap_analyst_email: str = "analyst@kestrel.local"
    bootstrap_analyst_password: str = ""
    bootstrap_api_key: str = ""
    seed_demo_tenants: bool = True

    # Ingestion
    ingest_rate_per_min: int = 600
    ingest_api_key_header: str = "X-API-Key"

    # Notifications / limits
    max_alerts_page: int = 100
    default_page_size: int = 25
    suspicious_hour_start: int = 0
    suspicious_hour_end: int = 5

    rules_file: Path = Field(default=BASE_DIR / "rules" / "kestrel-rules.yml")

    @field_validator("database_url")
    @classmethod
    def _normalise_sqlite(cls, value: str) -> str:
        if value.startswith("postgres://"):
            return value.replace("postgres://", "postgresql+psycopg://", 1)
        if value.startswith("postgresql://"):
            return value.replace("postgresql://", "postgresql+psycopg://", 1)
        return value

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def indexer_enabled(self) -> bool:
        return bool(self.indexer_url)

    @property
    def redis_enabled(self) -> bool:
        return bool(self.redis_url)

    @property
    def cookie_secure(self) -> bool:
        return self.secure_cookies or self.public_origin.startswith("https://")


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
