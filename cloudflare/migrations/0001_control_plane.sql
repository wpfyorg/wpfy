PRAGMA foreign_keys = ON;

CREATE TABLE servers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    enrollment_hash TEXT,
    enrollment_expires INTEGER NOT NULL,
    credential_hash TEXT UNIQUE,
    revoked_at INTEGER,
    revoked_by TEXT,
    last_seen INTEGER,
    reconciliation_job_id TEXT,
    inventory_json TEXT
);

CREATE TABLE jobs (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    server_id TEXT NOT NULL REFERENCES servers(id),
    request_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    domain TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('queued', 'dispatched', 'completed', 'expired', 'cancelled')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    completed_at INTEGER,
    reconciled_at INTEGER,
    reconciled_by TEXT,
    outcome_json TEXT,
    UNIQUE (server_id, request_id)
);

CREATE INDEX jobs_pending ON jobs(server_id, state, created_at, id);
CREATE INDEX jobs_history ON jobs(server_id, created_at DESC);
CREATE INDEX jobs_retention ON jobs(state, created_at);
CREATE UNIQUE INDEX jobs_one_dispatched ON jobs(server_id) WHERE state = 'dispatched';
