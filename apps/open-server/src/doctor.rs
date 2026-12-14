use std::net::TcpListener;
use std::path::Path;

use open_config::{ConfigLoader, ConfigOverrides, EnvSource, OpenConfig};
use open_core::{AppMode, BINARY_NAME, HealthStatus, VERSION};
use open_storage::Database;
use serde::{Deserialize, Serialize};

/// Severity of an individual `open-gw doctor` diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

/// Individual diagnostic item produced by `open-gw doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Full report emitted by `open-gw doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub service: String,
    pub version: String,
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    #[must_use]
    pub fn format_human(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("{} doctor (v{})\n", self.service, self.version));
        out.push_str("------------------------------------------------------------\n");
        for check in &self.checks {
            let badge = match check.status {
                CheckStatus::Pass => "[PASS]",
                CheckStatus::Warn => "[WARN]",
                CheckStatus::Fail => "[FAIL]",
            };
            out.push_str(&format!("{badge} {}: {}\n", check.name, check.message));
            if let Some(hint) = &check.hint {
                out.push_str(&format!("       hint: {hint}\n"));
            }
        }
        out.push_str("------------------------------------------------------------\n");
        if self.ok {
            out.push_str("Overall status: HEALTHY\n");
        } else {
            out.push_str("Overall status: UNHEALTHY (one or more critical checks failed)\n");
        }
        out
    }
}

/// Executes all M1 diagnostic checks without exposing any secret values.
pub async fn run_doctor(
    config_path: Option<&Path>,
    env: &impl EnvSource,
    overrides: ConfigOverrides,
) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Configuration loading & validation.
    let loaded = match ConfigLoader::load(config_path, env, overrides) {
        Ok(loaded) => {
            let source_desc = loaded.config_file.as_ref().map_or_else(
                || "defaults + env/CLI".to_owned(),
                |p| p.display().to_string(),
            );
            checks.push(DoctorCheck {
                name: "config".to_owned(),
                status: CheckStatus::Pass,
                message: format!(
                    "valid configuration loaded ({source_desc}); mode={}, bind={}",
                    loaded.config.mode, loaded.config.server.bind
                ),
                hint: None,
            });
            loaded
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "config".to_owned(),
                status: CheckStatus::Fail,
                message: err.to_string(),
                hint: Some(
                    "Fix the configuration file, environment variables, or CLI flags and re-run `open-gw doctor`."
                        .to_owned(),
                ),
            });
            return DoctorReport {
                service: BINARY_NAME.to_owned(),
                version: VERSION.to_owned(),
                ok: false,
                checks,
            };
        }
    };

    let config = &loaded.config;

    // 2. Deployment posture check.
    checks.push(check_deployment_posture(config));

    // 3. Data directory existence, writability, and permissions.
    checks.push(check_data_dir(&config.storage.data_dir));

    // 4. SQLite connectivity, migrations, WAL, foreign keys, and integrity_check.
    checks.push(check_sqlite(config).await);

    // 5. Bind address availability check.
    checks.push(check_bind_addr(config));

    // 6. Master key presence check (name-only check; never prints values).
    checks.push(check_master_key_presence(config, env));

    let ok = !checks.iter().any(|c| c.status == CheckStatus::Fail);

    DoctorReport {
        service: BINARY_NAME.to_owned(),
        version: VERSION.to_owned(),
        ok,
        checks,
    }
}

fn check_deployment_posture(config: &OpenConfig) -> DoctorCheck {
    if config.mode == AppMode::Server && config.is_public_bind() {
        DoctorCheck {
            name: "security_posture".to_owned(),
            status: CheckStatus::Warn,
            message: format!(
                "Server Mode is bound to non-loopback address {}; terminate HTTPS with a reverse proxy before exposing publicly",
                config.server.bind
            ),
            hint: Some(
                "Place OPEN behind a TLS-terminating reverse proxy or bind to 127.0.0.1 for local-only access."
                    .to_owned(),
            ),
        }
    } else {
        DoctorCheck {
            name: "security_posture".to_owned(),
            status: CheckStatus::Pass,
            message: format!(
                "mode '{}' bound to loopback address {}",
                config.mode, config.server.bind
            ),
            hint: None,
        }
    }
}

fn check_data_dir(data_dir: &Path) -> DoctorCheck {
    let existed = data_dir.exists();
    if let Err(err) = std::fs::create_dir_all(data_dir) {
        return DoctorCheck {
            name: "data_dir".to_owned(),
            status: CheckStatus::Fail,
            message: format!(
                "cannot create or access data directory '{}': {err}",
                data_dir.display()
            ),
            hint: Some(
                "Ensure the parent directory exists and is writable by the current user, or specify --data-dir."
                    .to_owned(),
            ),
        };
    }

    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
    }

    // Verify writability with a temporary probe file that is immediately deleted.
    let probe_path = data_dir.join(format!(".open-doctor-probe-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe_path);
        }
        Err(err) => {
            return DoctorCheck {
                name: "data_dir".to_owned(),
                status: CheckStatus::Fail,
                message: format!(
                    "data directory '{}' is not writable: {err}",
                    data_dir.display()
                ),
                hint: Some("Check directory ownership and write permissions.".to_owned()),
            };
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(data_dir) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o007 != 0 {
                return DoctorCheck {
                    name: "data_dir".to_owned(),
                    status: CheckStatus::Warn,
                    message: format!(
                        "data directory '{}' is writable but has permissive mode {:04o}",
                        data_dir.display(),
                        mode
                    ),
                    hint: Some(format!(
                        "Restrict permissions with `chmod 700 {}` to protect local state.",
                        data_dir.display()
                    )),
                };
            }
        }
    }

    DoctorCheck {
        name: "data_dir".to_owned(),
        status: CheckStatus::Pass,
        message: format!(
            "data directory '{}' is ready and writable",
            data_dir.display()
        ),
        hint: None,
    }
}

async fn check_sqlite(config: &OpenConfig) -> DoctorCheck {
    let db = match Database::connect_and_migrate(&config.storage).await {
        Ok(db) => db,
        Err(err) => {
            return DoctorCheck {
                name: "sqlite".to_owned(),
                status: CheckStatus::Fail,
                message: format!("SQLite initialization/migration failed: {err}"),
                hint: Some(
                    "Verify the database file is not corrupted and disk space is available."
                        .to_owned(),
                ),
            };
        }
    };

    let health = match db.health_check().await {
        Ok(h) => h,
        Err(err) => {
            db.close().await;
            return DoctorCheck {
                name: "sqlite".to_owned(),
                status: CheckStatus::Fail,
                message: format!("SQLite health check failed: {err}"),
                hint: None,
            };
        }
    };

    let integrity = match db.integrity_check().await {
        Ok(report) => report,
        Err(err) => {
            db.close().await;
            return DoctorCheck {
                name: "sqlite".to_owned(),
                status: CheckStatus::Fail,
                message: format!("SQLite PRAGMA integrity_check failed: {err}"),
                hint: None,
            };
        }
    };

    db.close().await;

    if !integrity.ok {
        return DoctorCheck {
            name: "sqlite".to_owned(),
            status: CheckStatus::Fail,
            message: format!(
                "SQLite integrity check reported errors: {}",
                integrity.messages.join("; ")
            ),
            hint: Some("Restore the database from a verified backup before starting.".to_owned()),
        };
    }

    if health.status != HealthStatus::Ok {
        return DoctorCheck {
            name: "sqlite".to_owned(),
            status: CheckStatus::Warn,
            message: format!(
                "SQLite connected (schema v{}, {} migrations) but journal_mode='{}', foreign_keys={}",
                health.schema_version,
                health.applied_migrations,
                health.journal_mode,
                health.foreign_keys
            ),
            hint: Some("Expected journal_mode='wal' and foreign_keys=true.".to_owned()),
        };
    }

    DoctorCheck {
        name: "sqlite".to_owned(),
        status: CheckStatus::Pass,
        message: format!(
            "SQLite healthy (journal_mode={}, foreign_keys={}, schema_version={}, migrations={}, integrity=ok)",
            health.journal_mode,
            health.foreign_keys,
            health.schema_version,
            health.applied_migrations
        ),
        hint: None,
    }
}

fn check_bind_addr(config: &OpenConfig) -> DoctorCheck {
    match TcpListener::bind(config.server.bind) {
        Ok(listener) => {
            let local_addr = listener
                .local_addr()
                .map_or_else(|_| config.server.bind.to_string(), |a| a.to_string());
            drop(listener);
            DoctorCheck {
                name: "network_bind".to_owned(),
                status: CheckStatus::Pass,
                message: format!("address {local_addr} is available to bind"),
                hint: None,
            }
        }
        Err(err) => DoctorCheck {
            name: "network_bind".to_owned(),
            status: CheckStatus::Fail,
            message: format!("cannot bind to {}: {err}", config.server.bind),
            hint: Some(
                "Stop the conflicting process or specify another port with --bind / OPEN_BIND."
                    .to_owned(),
            ),
        },
    }
}

fn check_master_key_presence(config: &OpenConfig, env: &impl EnvSource) -> DoctorCheck {
    let has_env_key = env
        .get("OPEN_MASTER_KEY")
        .is_some_and(|val| !val.trim().is_empty());

    if has_env_key {
        DoctorCheck {
            name: "master_key".to_owned(),
            status: CheckStatus::Pass,
            message: "OPEN_MASTER_KEY is configured in environment (value redacted)".to_owned(),
            hint: None,
        }
    } else if config.mode == AppMode::Server {
        DoctorCheck {
            name: "master_key".to_owned(),
            status: CheckStatus::Warn,
            message: "OPEN_MASTER_KEY is not set; required for secret encryption in Server Mode (enforced starting M2)".to_owned(),
            hint: Some(
                "Configure OPEN_MASTER_KEY or a 0600 master key file before enabling provider credentials."
                    .to_owned(),
            ),
        }
    } else {
        DoctorCheck {
            name: "master_key".to_owned(),
            status: CheckStatus::Pass,
            message: "OPEN_MASTER_KEY not configured yet (optional in M1 Local Mode; required once secret storage is enabled in M2)".to_owned(),
            hint: None,
        }
    }
}
