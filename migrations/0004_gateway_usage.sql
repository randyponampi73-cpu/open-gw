-- Milestone 4 (Gateway, Request Logging & Basic Usage) schema migration.
-- Additive and non-destructive for existing M1-M3 databases.

CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY NOT NULL,
    request_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    api_key_id TEXT REFERENCES api_keys(id) ON DELETE SET NULL,
    conversation_id TEXT,
    requested_model TEXT NOT NULL,
    resolved_provider_id TEXT,
    resolved_model_id TEXT,
    stream INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('succeeded', 'failed', 'cancelled')),
    error_code TEXT,
    http_status INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_requests_workspace_project_created
    ON requests(workspace_id, project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_requests_request_id
    ON requests(request_id);

CREATE TABLE IF NOT EXISTS request_attempts (
    id TEXT PRIMARY KEY NOT NULL,
    request_record_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    attempt_number INTEGER NOT NULL,
    provider_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed', 'stream_interrupted')),
    error_code TEXT,
    duration_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_request_attempts_record
    ON request_attempts(request_record_id, attempt_number);

CREATE TABLE IF NOT EXISTS usage_events (
    id TEXT PRIMARY KEY NOT NULL,
    request_record_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    api_key_id TEXT REFERENCES api_keys(id) ON DELETE SET NULL,
    provider_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    usage_status TEXT NOT NULL CHECK (usage_status IN ('reported', 'estimated', 'unknown')),
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    total_tokens INTEGER,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_usage_events_workspace_project_created
    ON usage_events(workspace_id, project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_usage_events_provider
    ON usage_events(workspace_id, project_id, provider_id);
CREATE INDEX IF NOT EXISTS idx_usage_events_model
    ON usage_events(workspace_id, project_id, model_id);

INSERT INTO schema_meta (key, value, updated_at)
VALUES ('schema_version', '4', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
ON CONFLICT(key) DO UPDATE SET
    value = excluded.value,
    updated_at = excluded.updated_at;
