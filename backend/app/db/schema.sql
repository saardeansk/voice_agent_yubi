-- VoiceGuard AI SQLite Schema (Phase 1 Foundation)
-- Prepared for deterministic policy versioning, audit persistence, idempotency,
-- and automated invariant verification.

CREATE TABLE IF NOT EXISTS policy_versions (
    id TEXT PRIMARY KEY,
    version_tag TEXT NOT NULL UNIQUE,
    config_hash TEXT NOT NULL,
    rules_json TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS calls (
    id TEXT PRIMARY KEY,
    external_call_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT NOT NULL,
    turn_count INTEGER NOT NULL CHECK (turn_count >= 1 AND turn_count <= 500),
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_runs (
    id TEXT PRIMARY KEY,
    call_id TEXT NOT NULL,
    policy_version_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'COMPLETED', 'FAILED')),
    risk_score REAL NOT NULL CHECK (risk_score >= 0.0 AND risk_score <= 100.0),
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    score_breakdown_json TEXT NOT NULL DEFAULT '{}',
    finding_count INTEGER NOT NULL DEFAULT 0 CHECK (finding_count >= 0),
    processing_ms REAL NOT NULL DEFAULT 0.0 CHECK (processing_ms >= 0.0),
    error_message TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY (call_id) REFERENCES calls(id) ON DELETE CASCADE,
    FOREIGN KEY (policy_version_id) REFERENCES policy_versions(id)
);

CREATE TABLE IF NOT EXISTS audit_findings (
    id TEXT PRIMARY KEY,
    audit_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('PII', 'POLICY', 'UNSAFE_RESPONSE', 'PROHIBITED_ACTION')),
    severity_impact TEXT NOT NULL CHECK (severity_impact IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    critical_override INTEGER NOT NULL DEFAULT 0 CHECK (critical_override IN (0, 1)),
    score_contribution REAL NOT NULL CHECK (score_contribution >= 0.0),
    turn_index INTEGER NOT NULL CHECK (turn_index >= 0 AND turn_index < 500),
    speaker TEXT NOT NULL CHECK (speaker IN ('USER', 'AGENT', 'SYSTEM', 'TOOL')),
    start_offset INTEGER NOT NULL CHECK (start_offset >= 0),
    end_offset INTEGER NOT NULL CHECK (end_offset > start_offset),
    masked_excerpt TEXT NOT NULL,
    explanation TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (audit_id) REFERENCES audit_runs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS idempotency_records (
    idempotency_key TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL,
    audit_id TEXT,
    status TEXT NOT NULL CHECK (status IN ('PROCESSING', 'COMPLETED', 'FAILED')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (audit_id) REFERENCES audit_runs(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS invariant_verifications (
    id TEXT PRIMARY KEY,
    audit_id TEXT,
    run_scope TEXT NOT NULL CHECK (run_scope IN ('PER_AUDIT', 'SWEEP')),
    invariant_name TEXT NOT NULL,
    passed INTEGER NOT NULL CHECK (passed IN (0, 1)),
    details_json TEXT NOT NULL DEFAULT '{}',
    checked_at TEXT NOT NULL,
    FOREIGN KEY (audit_id) REFERENCES audit_runs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_jobs (
    id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_hash TEXT NOT NULL,
    call_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'PROCESSING', 'COMPLETED', 'FAILED')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    audit_id TEXT,
    worker_id TEXT,
    error_message TEXT,
    available_at TEXT NOT NULL,
    claimed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY (audit_id) REFERENCES audit_runs(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_calls_external_id ON calls(external_call_id);
CREATE INDEX IF NOT EXISTS idx_calls_agent_id ON calls(agent_id);
CREATE INDEX IF NOT EXISTS idx_audit_runs_severity_created ON audit_runs(severity, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_runs_status_created ON audit_runs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_runs_created_at ON audit_runs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_runs_finding_count ON audit_runs(finding_count);
CREATE INDEX IF NOT EXISTS idx_audit_runs_call_id ON audit_runs(call_id);
CREATE INDEX IF NOT EXISTS idx_audit_findings_audit_id ON audit_findings(audit_id);
CREATE INDEX IF NOT EXISTS idx_audit_findings_category_rule ON audit_findings(category, rule_id);
CREATE INDEX IF NOT EXISTS idx_invariant_verifications_name_passed ON invariant_verifications(invariant_name, passed, checked_at);
CREATE INDEX IF NOT EXISTS idx_invariant_verifications_checked ON invariant_verifications(checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_jobs_status_available ON audit_jobs(status, available_at, created_at);
