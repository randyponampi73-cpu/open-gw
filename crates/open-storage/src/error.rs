use std::path::PathBuf;

use thiserror::Error;

/// Structured storage errors for SQLite initialization, migration, and queries.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("failed to create storage directory '{path}': {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to connect to SQLite database at '{path}': {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: sqlx::Error,
    },

    #[error("failed to run database migrations: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    #[error("database query failed: {0}")]
    Query(#[from] sqlx::Error),

    #[error("database invariant check failed: {0}")]
    Invariant(String),
}
