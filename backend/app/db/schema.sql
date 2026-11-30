-- PDFGuard schema v1. Idempotent: safe to run on every startup.
-- All timestamps are INTEGER Unix seconds (UTC). All ids are server-generated.

CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    last_login_at   INTEGER
);

-- Only a SHA-256 of the session token is stored, so a database leak does not yield usable sessions.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token   TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user    ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- Versioned scoring configuration. Rows are immutable: a change is a new version.
CREATE TABLE IF NOT EXISTS rule_config (
    version         INTEGER PRIMARY KEY AUTOINCREMENT,
    weights_json    TEXT NOT NULL,
    thresholds_json TEXT NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',
    created_by      TEXT REFERENCES users(id),
    created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
    id                TEXT PRIMARY KEY,
    owner_id          TEXT NOT NULL REFERENCES users(id),
    original_filename TEXT NOT NULL,
    sha256            TEXT NOT NULL,
    size_bytes        INTEGER NOT NULL CHECK (size_bytes >= 0),
    status            TEXT NOT NULL CHECK (status IN ('queued', 'processing', 'completed', 'encrypted', 'rejected', 'failed')),
    staged_name       TEXT,               -- file name only, inside the private staging dir; NULL once removed
    staged_expires_at INTEGER,
    latest_result_id  INTEGER,
    latest_score      INTEGER,
    latest_severity   TEXT CHECK (latest_severity IN ('low', 'medium', 'high')),
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    deleted_at        INTEGER
);
-- Resubmitting the same file by the same owner maps to the same live case (idempotent upload).
CREATE UNIQUE INDEX IF NOT EXISTS uq_cases_owner_sha ON cases(owner_id, sha256) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_cases_status   ON cases(status);
CREATE INDEX IF NOT EXISTS idx_cases_severity ON cases(latest_severity);
CREATE INDEX IF NOT EXISTS idx_cases_created  ON cases(created_at);

-- Every analysis run is kept as evidence together with the rule version that produced it.
CREATE TABLE IF NOT EXISTS analysis_results (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id        TEXT NOT NULL REFERENCES cases(id),
    rule_version   INTEGER NOT NULL REFERENCES rule_config(version),
    engine_version TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('completed', 'encrypted', 'rejected', 'failed')),
    risk_score     INTEGER,
    severity       TEXT CHECK (severity IN ('low', 'medium', 'high')),
    result_json    TEXT NOT NULL,
    latency_ms     INTEGER,
    created_by     TEXT REFERENCES users(id),
    created_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_results_case ON analysis_results(case_id);

-- Append-only audit trail. Each row's hash covers the previous row's hash (tamper evidence).
-- No foreign keys on purpose: the trail must outlive any user or case.
CREATE TABLE IF NOT EXISTS audit_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             INTEGER NOT NULL,
    actor_id       TEXT,
    actor_username TEXT,
    actor_role     TEXT,
    action         TEXT NOT NULL,
    target_type    TEXT,
    target_id      TEXT,
    outcome        TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    request_id     TEXT,
    source_ip      TEXT,
    detail_json    TEXT NOT NULL DEFAULT '{}',
    prev_hash      TEXT NOT NULL,
    hash           TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_audit_ts     ON audit_events(ts);
CREATE INDEX IF NOT EXISTS idx_audit_actor  ON audit_events(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);

CREATE TRIGGER IF NOT EXISTS audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;

CREATE TRIGGER IF NOT EXISTS rule_config_no_update BEFORE UPDATE ON rule_config
BEGIN SELECT RAISE(ABORT, 'rule_config is immutable'); END;
CREATE TRIGGER IF NOT EXISTS rule_config_no_delete BEFORE DELETE ON rule_config
BEGIN SELECT RAISE(ABORT, 'rule_config is immutable'); END;

CREATE TRIGGER IF NOT EXISTS analysis_results_no_update BEFORE UPDATE ON analysis_results
BEGIN SELECT RAISE(ABORT, 'analysis_results is immutable'); END;
CREATE TRIGGER IF NOT EXISTS analysis_results_no_delete BEFORE DELETE ON analysis_results
BEGIN SELECT RAISE(ABORT, 'analysis_results is immutable'); END;
