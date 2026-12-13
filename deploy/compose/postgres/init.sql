-- Kestrel SOC - PostgreSQL bootstrap (runs once on an empty volume)
-- The application creates its own schema idempotently at start-up.
-- pg_trgm accelerates the alert search box without a search cluster.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

ALTER DATABASE kestrel SET timezone TO 'UTC';

COMMENT ON DATABASE kestrel IS 'Kestrel SOC telemetry triage store (synthetic data only)';
