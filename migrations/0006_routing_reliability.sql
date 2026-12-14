-- Milestone 6 (Routing Policies, Provider Cooldowns & Idempotency Keys) schema migration.
-- Additive and non-destructive for existing M1-M5 databases.

CREATE TABLE IF NOT EXISTS routing_policies (
    id TEXT PRIMARY KEY NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('manual', 'priority')),
    targets_json TEXT NOT NULL DEFAULT '[]',
    max_retries INTEGER NOT NULL DEFAULT 1,
    cooldown_secs INTEGER NOT NULL DEFAULT 30,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(workspace_id, project_id, name)
);

CREATE INDEX IF NOT EXISTS idx_routing_policies_project_active
    ON routing_policies(workspace_id, project_id, is_active);

CREATE TABLE IF NOT EXISTS provider_cooldowns (
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    provider_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('healthy', 'cooldown')),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    cooldown_until TEXT,
    last_failure_at TEXT,
    last_success_at TEXT,
    last_error_code TEXT,
    last_latency_ms INTEGER,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, provider_id, model_id)
);

CREATE INDEX IF NOT EXISTS idx_provider_cooldowns_workspace_state
    ON provider_cooldowns(workspace_id, state);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    key_hash TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, project_id, key_hash)
);

CREATE INDEX IF NOT EXISTS idx_idempotency_keys_expires
    ON idempotency_keys(expires_at);

INSERT INTO schema_meta (key, value, updated_at)
VALUES ('schema_version', '6', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
ON CONFLICT(key) DO UPDATE SET
    value = excluded.value,
    updated_at = excluded.updated_at;
