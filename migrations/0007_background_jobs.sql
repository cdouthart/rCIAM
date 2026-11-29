-- Milestone 7: Stateless horizontal scaling background jobs table (FOR UPDATE SKIP LOCKED)
CREATE TABLE IF NOT EXISTS background_jobs (
    id         UUID PRIMARY KEY,
    job_type   TEXT NOT NULL,
    tenant_id  UUID REFERENCES tenants (id) ON DELETE CASCADE,
    payload    JSONB NOT NULL DEFAULT '{}'::jsonb,
    status     TEXT NOT NULL DEFAULT 'pending',
    run_after  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_at  TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_background_jobs_due ON background_jobs (status, run_after);

