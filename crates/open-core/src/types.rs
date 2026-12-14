use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Operating mode of the OPEN gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppMode {
    /// Local-first personal mode: loopback bind only (`127.0.0.1` / `::1`).
    #[default]
    Local,
    /// Explicit server deployment mode with stricter security posture checks.
    Server,
}

impl AppMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Server => "server",
        }
    }
}

impl fmt::Display for AppMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AppMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "server" => Ok(Self::Server),
            other => Err(format!(
                "unsupported mode '{other}'; expected 'local' or 'server'"
            )),
        }
    }
}

/// High-level service or subsystem health status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    Ok,
    Degraded,
    Unavailable,
}

/// Sanitized database health report exposed by `/health` and `/ready`.
/// Intentionally omits filesystem paths or connection strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseHealth {
    pub status: HealthStatus,
    pub journal_mode: String,
    pub foreign_keys: bool,
    pub schema_version: String,
    pub applied_migrations: u64,
}

/// JSON payload returned by `GET /health` and `GET /ready`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: HealthStatus,
    pub service: String,
    pub version: String,
    pub mode: AppMode,
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    pub database: DatabaseHealth,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_app_mode_case_insensitively() {
        assert_eq!("local".parse::<AppMode>(), Ok(AppMode::Local));
        assert_eq!("SERVER".parse::<AppMode>(), Ok(AppMode::Server));
        assert!("prod".parse::<AppMode>().is_err());
    }
}
