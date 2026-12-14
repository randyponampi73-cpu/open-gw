use std::path::PathBuf;

use thiserror::Error;

/// Actionable configuration errors surfaced during startup or `open-gw doctor`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error(
        "config file not found at '{path}': check the --config / OPEN_CONFIG path or omit it to use defaults"
    )]
    FileNotFound { path: PathBuf },

    #[error("failed to read config file '{path}': {source}")]
    ReadFailed {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "invalid TOML syntax or unknown field in config file '{path}': {message}. Check field names and types in your config file."
    )]
    ParseToml { path: PathBuf, message: String },

    #[error("invalid value for '{field}' (source: {source_name}): {detail}")]
    InvalidValue {
        field: &'static str,
        source_name: String,
        detail: String,
    },

    #[error(
        "unsafe bind address '{bind}' in local mode: local mode only permits loopback addresses (e.g. 127.0.0.1:8080 or [::1]:8080). Pass --mode server or set mode = \"server\" explicitly to expose non-loopback interfaces."
    )]
    UnsafeLocalBind { bind: String },

    #[error("invalid data directory '{path}': {detail}")]
    InvalidDataDir { path: PathBuf, detail: String },
}
