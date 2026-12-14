-- Milestone 3 (Provider Engine & OAuth Framework) schema migration.
-- Additive and non-destructive for existing M1/M2 databases.

CREATE TABLE IF NOT EXISTS providers (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    auth_methods_json TEXT NOT NULL,
    integration_status TEXT NOT NULL CHECK (
        integration_status IN (
            'supported',
            'approval_required',
            'not_supported',
            'unverified',
            'temporarily_unavailable'
        )
    ),
    runtime_status TEXT NOT NULL CHECK (
        runtime_status IN (
            'active',
            'disabled',
            'maintenance',
            'degraded',
            'unavailable'
        )
    ),
    docs_url TEXT,
    verified_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provider_connections (
    id TEXT PRIMARY KEY NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    display_name TEXT NOT NULL,
    auth_method TEXT NOT NULL CHECK (auth_method IN ('oauth', 'api_key', 'local_loopback')),
    status TEXT NOT NULL CHECK (
        status IN (
            'not_connected',
            'connecting',
            'connected',
            'expired',
            'revoked',
            'error'
        )
    ),
    key_id TEXT NOT NULL,
    encrypted_secret BLOB NOT NULL,
    encrypted_refresh_token BLOB,
    scopes_json TEXT NOT NULL,
    token_expires_at TEXT,
    last_verified_at TEXT,
    last_error_code TEXT,
    created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (workspace_id, provider_id)
);

CREATE INDEX IF NOT EXISTS idx_provider_connections_workspace
    ON provider_connections(workspace_id);
CREATE INDEX IF NOT EXISTS idx_provider_connections_key_id
    ON provider_connections(key_id);

CREATE TABLE IF NOT EXISTS provider_models (
    id TEXT PRIMARY KEY NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    connection_id TEXT NOT NULL REFERENCES provider_connections(id) ON DELETE CASCADE,
    model_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    context_window INTEGER,
    max_input_tokens INTEGER,
    max_output_tokens INTEGER,
    capabilities_json TEXT NOT NULL,
    is_enabled INTEGER NOT NULL DEFAULT 1,
    is_available INTEGER NOT NULL DEFAULT 1,
    last_verified_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (workspace_id, provider_id, model_id)
);

CREATE INDEX IF NOT EXISTS idx_provider_models_workspace_provider
    ON provider_models(workspace_id, provider_id);

CREATE TABLE IF NOT EXISTS oauth_states (
    id TEXT PRIMARY KEY NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    state_hash TEXT NOT NULL UNIQUE,
    redirect_uri TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    key_id TEXT NOT NULL,
    encrypted_pkce_verifier BLOB NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_states_expires_at
    ON oauth_states(expires_at);
CREATE INDEX IF NOT EXISTS idx_oauth_states_workspace
    ON oauth_states(workspace_id, provider_id);

INSERT INTO schema_meta (key, value, updated_at)
VALUES ('schema_version', '3', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
ON CONFLICT(key) DO UPDATE SET
    value = excluded.value,
    updated_at = excluded.updated_at;
