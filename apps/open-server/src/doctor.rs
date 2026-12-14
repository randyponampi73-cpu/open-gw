use std::io::ErrorKind as IoErrorKind;
use std::path::Path;

use open_config::{ConfigLoader, ConfigOverrides, EnvSource, OpenConfig};
use open_core::{AppMode, BINARY_NAME, HealthStatus, VERSION};
use open_security::{SecurityError, check_key_file_permissions};
use open_storage::Database;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use uuid::Uuid;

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

/// Executes non-mutating diagnostic checks without exposing secret values (Fixes Audit F-04, F-05, F-07).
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

    // 3. Data directory existence, writability, and Unix 0o077 permissions (async, non-creating).
    checks.push(check_data_dir(&config.storage.data_dir).await);

    // 4. Non-mutating read-only SQLite inspection & admin existence check.
    let (sqlite_check, admin_check) = check_sqlite_and_admin(config).await;
    checks.push(sqlite_check);
    checks.push(admin_check);

    // 5. Async TCP bind check (reports AddrInUse as contextual warning rather than hard failure).
    checks.push(check_bind_addr(config).await);

    // 6. Master key presence & 0600 file permission check (never prints secret values).
    checks.push(check_master_key(config, env).await);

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
                "mode '{}' bound to loopback address {} (Local Mode Host/Origin guards active)",
                config.mode, config.server.bind
            ),
            hint: None,
        }
    }
}

async fn check_data_dir(data_dir: &Path) -> DoctorCheck {
    let exists = tokio::fs::try_exists(data_dir).await.unwrap_or(false);
    if !exists {
        return DoctorCheck {
            name: "data_dir".to_owned(),
            status: CheckStatus::Warn,
            message: format!(
                "data directory '{}' does not exist yet (doctor does not mutate disk)",
                data_dir.display()
            ),
            hint: Some(
                "Run `open-gw setup` to initialize the data directory, master key, and database."
                    .to_owned(),
            ),
        };
    }

    // Verify writability with a collision-free UUID probe file that is immediately deleted (Fixes Audit F-04).
    let probe_path = data_dir.join(format!(".open-doctor-probe-{}", Uuid::new_v4().simple()));
    match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
        .await
    {
        Ok(_) => {
            let _ = tokio::fs::remove_file(&probe_path).await;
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
        if let Ok(meta) = tokio::fs::metadata(data_dir).await {
            let mode = meta.permissions().mode() & 0o777;
            // Enforce owner-only (0o077 checks both group and world bits — Fixes Audit F-05).
            if mode & 0o077 != 0 {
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
            "data directory '{}' exists, is writable, and has owner-only permissions",
            data_dir.display()
        ),
        hint: None,
    }
}

async fn check_sqlite_and_admin(config: &OpenConfig) -> (DoctorCheck, DoctorCheck) {
    let inspection = match Database::inspect_readonly(&config.storage).await {
        Ok(res) => res,
        Err(err) => {
            return (
                DoctorCheck {
                    name: "sqlite".to_owned(),
                    status: CheckStatus::Fail,
                    message: format!("SQLite read-only inspection failed: {err}"),
                    hint: Some(
                        "Verify the database file is not corrupted and readable by this user."
                            .to_owned(),
                    ),
                },
                DoctorCheck {
                    name: "admin_account".to_owned(),
                    status: CheckStatus::Fail,
                    message: "cannot verify administrator account because SQLite inspection failed"
                        .to_owned(),
                    hint: None,
                },
            );
        }
    };

    if !inspection.exists {
        let admin_status = if config.mode == AppMode::Server {
            CheckStatus::Fail
        } else {
            CheckStatus::Warn
        };
        return (
            DoctorCheck {
                name: "sqlite".to_owned(),
                status: CheckStatus::Warn,
                message: format!(
                    "SQLite database '{}' has not been initialized yet",
                    config.storage.resolved_database_path().display()
                ),
                hint: Some("Run `open-gw setup` to initialize the database and create an administrator.".to_owned()),
            },
            DoctorCheck {
                name: "admin_account".to_owned(),
                status: admin_status,
                message: "no administrator account initialized yet".to_owned(),
                hint: Some("Run `open-gw setup` to create an administrator account (no default password exists).".to_owned()),
            },
        );
    }

    let sqlite_check = match (inspection.health, inspection.integrity) {
        (Some(health), Some(integrity)) => {
            if !integrity.ok {
                DoctorCheck {
                    name: "sqlite".to_owned(),
                    status: CheckStatus::Fail,
                    message: format!(
                        "SQLite integrity check reported errors: {}",
                        integrity.messages.join("; ")
                    ),
                    hint: Some(
                        "Restore the database from a verified backup before starting.".to_owned(),
                    ),
                }
            } else if health.applied_migrations < inspection.expected_migrations {
                DoctorCheck {
                    name: "sqlite".to_owned(),
                    status: CheckStatus::Warn,
                    message: format!(
                        "SQLite healthy (integrity=ok) but {} of {} migrations are applied",
                        health.applied_migrations, inspection.expected_migrations
                    ),
                    hint: Some(
                        "Start `open-gw serve` or run `open-gw setup` to apply pending migrations."
                            .to_owned(),
                    ),
                }
            } else if health.status != HealthStatus::Ok {
                DoctorCheck {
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
                }
            } else {
                DoctorCheck {
                    name: "sqlite".to_owned(),
                    status: CheckStatus::Pass,
                    message: format!(
                        "SQLite healthy (journal_mode={}, foreign_keys={}, schema_version={}, migrations={}/{}, integrity=ok)",
                        health.journal_mode,
                        health.foreign_keys,
                        health.schema_version,
                        health.applied_migrations,
                        inspection.expected_migrations
                    ),
                    hint: None,
                }
            }
        }
        _ => DoctorCheck {
            name: "sqlite".to_owned(),
            status: CheckStatus::Fail,
            message: "incomplete SQLite inspection response".to_owned(),
            hint: None,
        },
    };

    let admin_check = if inspection.admin_count > 0 {
        DoctorCheck {
            name: "admin_account".to_owned(),
            status: CheckStatus::Pass,
            message: format!(
                "{} active administrator account(s) configured",
                inspection.admin_count
            ),
            hint: None,
        }
    } else if config.mode == AppMode::Server {
        DoctorCheck {
            name: "admin_account".to_owned(),
            status: CheckStatus::Fail,
            message: "no active administrator account found (mandatory in Server Mode)".to_owned(),
            hint: Some("Run `open-gw setup` before starting Server Mode.".to_owned()),
        }
    } else {
        DoctorCheck {
            name: "admin_account".to_owned(),
            status: CheckStatus::Warn,
            message: "no active administrator account found yet".to_owned(),
            hint: Some("Run `open-gw setup` to create an administrator, default workspace, and default project.".to_owned()),
        }
    };

    (sqlite_check, admin_check)
}

async fn check_bind_addr(config: &OpenConfig) -> DoctorCheck {
    match TcpListener::bind(config.server.bind).await {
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
        Err(err) if err.kind() == IoErrorKind::AddrInUse => DoctorCheck {
            name: "network_bind".to_owned(),
            status: CheckStatus::Warn,
            message: format!("address {} is already in use", config.server.bind),
            hint: Some(
                "Expected if `open-gw serve` is already running on this address; otherwise choose another port with --bind / OPEN_BIND."
                    .to_owned(),
            ),
        },
        Err(err) => DoctorCheck {
            name: "network_bind".to_owned(),
            status: CheckStatus::Fail,
            message: format!("cannot bind to {}: {err}", config.server.bind),
            hint: Some(
                "Verify network interface configuration or specify another address with --bind / OPEN_BIND."
                    .to_owned(),
            ),
        },
    }
}

async fn check_master_key(config: &OpenConfig, env: &impl EnvSource) -> DoctorCheck {
    let has_env_key = env
        .get("OPEN_MASTER_KEY")
        .is_some_and(|val| !val.trim().is_empty());

    if has_env_key {
        return DoctorCheck {
            name: "master_key".to_owned(),
            status: CheckStatus::Pass,
            message: "OPEN_MASTER_KEY is configured in environment (value redacted)".to_owned(),
            hint: None,
        };
    }

    let key_file = config
        .security
        .resolved_master_key_file(&config.storage.data_dir);
    let key_file_exists = tokio::fs::try_exists(&key_file).await.unwrap_or(false);

    if key_file_exists {
        match check_key_file_permissions(&key_file) {
            Ok(()) => DoctorCheck {
                name: "master_key".to_owned(),
                status: CheckStatus::Pass,
                message: format!(
                    "master key file '{}' exists with owner-only (0600) permissions",
                    key_file.display()
                ),
                hint: None,
            },
            Err(SecurityError::InsecureKeyFilePermissions { mode, .. }) => DoctorCheck {
                name: "master_key".to_owned(),
                status: CheckStatus::Fail,
                message: format!(
                    "master key file '{}' has insecure permissions {:04o}",
                    key_file.display(),
                    mode
                ),
                hint: Some(format!(
                    "Run `chmod 600 {}` immediately.",
                    key_file.display()
                )),
            },
            Err(err) => DoctorCheck {
                name: "master_key".to_owned(),
                status: CheckStatus::Fail,
                message: format!("master key file check failed: {err}"),
                hint: None,
            },
        }
    } else if config.mode == AppMode::Server {
        DoctorCheck {
            name: "master_key".to_owned(),
            status: CheckStatus::Fail,
            message: format!(
                "master key missing in Server Mode (neither OPEN_MASTER_KEY nor '{}' exists)",
                key_file.display()
            ),
            hint: Some(
                "Set OPEN_MASTER_KEY or run `open-gw setup` to create a 0600 master key file."
                    .to_owned(),
            ),
        }
    } else {
        DoctorCheck {
            name: "master_key".to_owned(),
            status: CheckStatus::Warn,
            message: format!(
                "no master key configured yet (expected OPEN_MASTER_KEY or '{}')",
                key_file.display()
            ),
            hint: Some("Run `open-gw setup` to generate a 0600 master key file.".to_owned()),
        }
    }
}
