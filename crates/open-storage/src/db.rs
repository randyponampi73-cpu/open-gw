use std::path::{Path, PathBuf};
use std::time::Duration;

use open_config::StorageConfig;
use open_core::{DatabaseHealth, HealthStatus};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use tracing::{debug, info};

use crate::StorageError;

/// Embedded SQLx migrator compiled from the workspace `migrations/` directory.
pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// Result of running SQLite's `PRAGMA integrity_check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub ok: bool,
    pub messages: Vec<String>,
}

/// Result of non-mutating read-only database inspection for `open-gw doctor` (Fixes Audit F-04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadonlyDbInspection {
    pub exists: bool,
    pub health: Option<DatabaseHealth>,
    pub integrity: Option<IntegrityReport>,
    pub expected_migrations: u64,
    pub admin_count: u64,
}

/// Managed SQLite connection pool and lifecycle handle.
#[derive(Debug, Clone)]
pub struct Database {
    pool: SqlitePool,
    path: PathBuf,
}

impl Database {
    /// Initializes the parent directory asynchronously if needed, opens a bounded SQLite pool with
    /// `foreign_keys = ON`, `WAL` journal mode, and `busy_timeout`, then runs pending migrations.
    pub async fn connect_and_migrate(config: &StorageConfig) -> Result<Self, StorageError> {
        let db_path = config.resolved_database_path();
        ensure_parent_dir_async(&db_path).await?;

        let connect_options = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_millis(config.busy_timeout_ms));

        let pool = SqlitePoolOptions::new()
            .max_connections(config.max_connections)
            .acquire_timeout(Duration::from_millis(config.busy_timeout_ms.max(1_000)))
            .connect_with(connect_options)
            .await
            .map_err(|source| StorageError::Connect {
                path: db_path.clone(),
                source,
            })?;

        MIGRATOR.run(&pool).await?;

        let db = Self {
            pool,
            path: db_path,
        };

        // Verify required SQLite invariants immediately after startup.
        let health = db.health_check().await?;
        if !health.foreign_keys {
            return Err(StorageError::Invariant(
                "SQLite PRAGMA foreign_keys is disabled after initialization".to_owned(),
            ));
        }

        info!(
            journal_mode = %health.journal_mode,
            foreign_keys = health.foreign_keys,
            schema_version = %health.schema_version,
            applied_migrations = health.applied_migrations,
            "SQLite storage initialized and migrations verified"
        );

        Ok(db)
    }

    /// Inspects an existing SQLite database in read-only mode without creating files or running
    /// schema migrations (Fixes Audit F-04).
    pub async fn inspect_readonly(
        config: &StorageConfig,
    ) -> Result<ReadonlyDbInspection, StorageError> {
        let db_path = config.resolved_database_path();
        let expected_migrations = u64::try_from(MIGRATOR.migrations.len()).unwrap_or(0);

        if !tokio::fs::try_exists(&db_path).await.unwrap_or(false) {
            return Ok(ReadonlyDbInspection {
                exists: false,
                health: None,
                integrity: None,
                expected_migrations,
                admin_count: 0,
            });
        }

        let connect_options = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(false)
            .read_only(true)
            .foreign_keys(true)
            .busy_timeout(Duration::from_millis(config.busy_timeout_ms));

        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(config.busy_timeout_ms.max(1_000)))
            .connect_with(connect_options)
            .await
            .map_err(|source| StorageError::Connect {
                path: db_path.clone(),
                source,
            })?;

        let db = Self {
            pool,
            path: db_path,
        };

        let health = db.health_check().await?;
        let integrity = db.integrity_check().await?;

        let admin_count = match sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1",
        )
        .fetch_one(&db.pool)
        .await
        {
            Ok(count) => u64::try_from(count).unwrap_or(0),
            Err(_) => 0,
        };

        db.close().await;

        Ok(ReadonlyDbInspection {
            exists: true,
            health: Some(health),
            integrity: Some(integrity),
            expected_migrations,
            admin_count,
        })
    }

    /// Returns a reference to the underlying bounded SQLite connection pool.
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Returns the filesystem path of the SQLite database file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Checks database connectivity, WAL mode, foreign keys, and schema metadata.
    pub async fn health_check(&self) -> Result<DatabaseHealth, StorageError> {
        let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&self.pool)
            .await?;

        let foreign_keys_raw: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&self.pool)
            .await?;
        let foreign_keys = foreign_keys_raw == 1;

        let schema_version = self
            .get_meta("schema_version")
            .await?
            .unwrap_or_else(|| "unknown".to_owned());

        let applied_migrations_i64: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE success = 1")
                .fetch_one(&self.pool)
                .await?;
        let applied_migrations = u64::try_from(applied_migrations_i64).unwrap_or(0);

        let status = if foreign_keys && journal_mode.eq_ignore_ascii_case("wal") {
            HealthStatus::Ok
        } else {
            HealthStatus::Degraded
        };

        debug!(
            journal_mode = %journal_mode,
            foreign_keys,
            schema_version = %schema_version,
            applied_migrations,
            "Database health check completed"
        );

        Ok(DatabaseHealth {
            status,
            journal_mode: journal_mode.to_ascii_lowercase(),
            foreign_keys,
            schema_version,
            applied_migrations,
        })
    }

    /// Runs `PRAGMA integrity_check` for `open-gw doctor`.
    pub async fn integrity_check(&self) -> Result<IntegrityReport, StorageError> {
        let rows: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_all(&self.pool)
            .await?;
        let ok = rows.len() == 1 && rows[0].eq_ignore_ascii_case("ok");
        Ok(IntegrityReport { ok, messages: rows })
    }

    /// Reads a key from `schema_meta` using compile-time checked SQLx metadata.
    pub async fn get_meta(&self, key: &str) -> Result<Option<String>, StorageError> {
        let value = sqlx::query_scalar!("SELECT value FROM schema_meta WHERE key = ?1", key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(value)
    }

    /// Upserts a key in `schema_meta` using compile-time checked SQLx metadata.
    pub async fn set_meta(&self, key: &str, value: &str) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            r#"
            INSERT INTO schema_meta (key, value, updated_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at
            "#,
            key,
            value,
            now
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Creates a consistent, live-safe SQLite backup using `VACUUM INTO` (never raw file copy
    /// while running per PRD Section 11), verifies `PRAGMA integrity_check`, and sets `0600` perms.
    pub async fn backup_to_path(&self, dest: &Path) -> Result<BackupReport, StorageError> {
        ensure_parent_dir_async(dest).await?;
        if tokio::fs::try_exists(dest).await.unwrap_or(false) {
            return Err(StorageError::Invariant(format!(
                "backup destination '{}' already exists; choose a new path",
                dest.display()
            )));
        }

        let dest_str = dest.to_str().ok_or_else(|| {
            StorageError::Invariant("backup destination path must be valid UTF-8".to_owned())
        })?;

        sqlx::query("VACUUM INTO ?1")
            .bind(dest_str)
            .execute(&self.pool)
            .await?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600)).await;
        }

        // Verify the resulting backup file in read-only mode before declaring success.
        let verify_opts = SqliteConnectOptions::new()
            .filename(dest)
            .read_only(true)
            .create_if_missing(false);
        let verify_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(verify_opts)
            .await?;
        let rows: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_all(&verify_pool)
            .await?;
        let schema_version: String =
            sqlx::query_scalar("SELECT value FROM schema_meta WHERE key = 'schema_version'")
                .fetch_optional(&verify_pool)
                .await?
                .unwrap_or_else(|| "unknown".to_owned());
        verify_pool.close().await;

        let ok = rows.len() == 1 && rows[0].eq_ignore_ascii_case("ok");
        if !ok {
            let _ = tokio::fs::remove_file(dest).await;
            return Err(StorageError::Invariant(format!(
                "backup integrity_check failed: {}",
                rows.join("; ")
            )));
        }

        let size_bytes = tokio::fs::metadata(dest)
            .await
            .map(|m| m.len())
            .unwrap_or(0);

        Ok(BackupReport {
            path: dest.to_path_buf(),
            size_bytes,
            schema_version,
            integrity_ok: true,
            created_at: now_rfc3339()?,
        })
    }

    /// Validates a backup SQLite file (`PRAGMA integrity_check` + `schema_meta`) and restores it
    /// safely to `target_db_path`, clearing stale WAL/SHM sidecar files.
    pub async fn restore_from_backup(
        backup_path: &Path,
        target_db_path: &Path,
    ) -> Result<BackupReport, StorageError> {
        if !tokio::fs::try_exists(backup_path).await.unwrap_or(false) {
            return Err(StorageError::Invariant(format!(
                "backup file '{}' does not exist",
                backup_path.display()
            )));
        }

        // Verify backup integrity & schema_meta BEFORE touching target database.
        let verify_opts = SqliteConnectOptions::new()
            .filename(backup_path)
            .read_only(true)
            .create_if_missing(false);
        let verify_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(verify_opts)
            .await?;
        let rows: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_all(&verify_pool)
            .await?;
        let schema_version: String =
            sqlx::query_scalar("SELECT value FROM schema_meta WHERE key = 'schema_version'")
                .fetch_optional(&verify_pool)
                .await?
                .ok_or_else(|| {
                    StorageError::Invariant(
                        "backup file is missing OPEN schema_meta table/version".to_owned(),
                    )
                })?;
        verify_pool.close().await;

        if !(rows.len() == 1 && rows[0].eq_ignore_ascii_case("ok")) {
            return Err(StorageError::Invariant(format!(
                "backup integrity_check failed: {}",
                rows.join("; ")
            )));
        }

        ensure_parent_dir_async(target_db_path).await?;
        let staging_path = target_db_path.with_extension("db.restore.tmp");
        tokio::fs::copy(backup_path, &staging_path)
            .await
            .map_err(|source| StorageError::CreateDir {
                path: staging_path.clone(),
                source,
            })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                tokio::fs::set_permissions(&staging_path, std::fs::Permissions::from_mode(0o600))
                    .await;
        }

        // Remove stale WAL/SHM sidecars if present before atomic rename.
        let wal_path = PathBuf::from(format!("{}-wal", target_db_path.display()));
        let shm_path = PathBuf::from(format!("{}-shm", target_db_path.display()));
        let _ = tokio::fs::remove_file(&wal_path).await;
        let _ = tokio::fs::remove_file(&shm_path).await;

        tokio::fs::rename(&staging_path, target_db_path)
            .await
            .map_err(|source| StorageError::CreateDir {
                path: target_db_path.to_path_buf(),
                source,
            })?;

        let size_bytes = tokio::fs::metadata(target_db_path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);

        Ok(BackupReport {
            path: target_db_path.to_path_buf(),
            size_bytes,
            schema_version,
            integrity_ok: true,
            created_at: now_rfc3339()?,
        })
    }

    /// Gracefully closes all connections in the pool.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// Metadata returned after a verified SQLite backup or restore operation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupReport {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub schema_version: String,
    pub integrity_ok: bool,
    pub created_at: String,
}

pub(crate) fn now_rfc3339() -> Result<String, StorageError> {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|err| StorageError::Invariant(format!("failed to format UTC timestamp: {err}")))
}

async fn ensure_parent_dir_async(db_path: &Path) -> Result<(), StorageError> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let existed = tokio::fs::try_exists(parent).await.unwrap_or(false);
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|source| StorageError::CreateDir {
                path: parent.to_path_buf(),
                source,
            })?;

        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o700);
            if let Err(err) = tokio::fs::set_permissions(parent, perms).await {
                tracing::warn!(
                    error = %err,
                    "Could not restrict newly created data directory permissions to 0700"
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn test_storage_config(dir: &Path) -> StorageConfig {
        StorageConfig {
            data_dir: dir.to_path_buf(),
            database_path: None,
            max_connections: 4,
            busy_timeout_ms: 5_000,
        }
    }

    #[tokio::test]
    async fn initializes_sqlite_with_wal_foreign_keys_and_migrations() {
        let tmp = TempDir::new().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else {
            return;
        };

        let cfg = test_storage_config(tmp.path());
        let db = Database::connect_and_migrate(&cfg).await;
        assert!(db.is_ok(), "connect_and_migrate failed: {db:?}");

        if let Ok(db) = db {
            let health = db.health_check().await;
            assert!(health.is_ok());
            if let Ok(health) = health {
                assert_eq!(health.status, HealthStatus::Ok);
                assert_eq!(health.journal_mode, "wal");
                assert!(health.foreign_keys);
                assert_eq!(health.schema_version, "6");
                assert!(health.applied_migrations >= 6);
            }

            let integrity = db.integrity_check().await;
            assert!(integrity.is_ok());
            if let Ok(integrity) = integrity {
                assert!(integrity.ok);
            }

            // Live VACUUM INTO backup & verified restore roundtrip.
            let backup_file = tmp.path().join("backups").join("snapshot.db");
            let report = db.backup_to_path(&backup_file).await;
            assert!(report.is_ok(), "backup failed: {report:?}");
            if let Ok(r) = report {
                assert!(r.integrity_ok);
                assert_eq!(r.schema_version, "6");
                assert!(r.size_bytes > 0);
            }

            let restored_path = tmp.path().join("restored").join("open.db");
            let restore = Database::restore_from_backup(&backup_file, &restored_path).await;
            assert!(restore.is_ok(), "restore failed: {restore:?}");

            db.close().await;
        }
    }

    #[tokio::test]
    async fn readonly_inspection_does_not_create_database() {
        let tmp = TempDir::new().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else {
            return;
        };

        let cfg = test_storage_config(&tmp.path().join("nonexistent-dir"));
        let report = Database::inspect_readonly(&cfg).await;
        assert!(report.is_ok());
        if let Ok(report) = report {
            assert!(!report.exists);
            assert!(report.health.is_none());
            assert!(!cfg.resolved_database_path().exists());
        }
    }

    #[tokio::test]
    async fn repeated_startups_preserve_existing_data_without_corruption() {
        let tmp = TempDir::new().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else {
            return;
        };

        let cfg = test_storage_config(tmp.path());

        let first = Database::connect_and_migrate(&cfg).await;
        assert!(first.is_ok());
        if let Ok(db) = first {
            let set_res = db.set_meta("install_marker", "persisted-value-1").await;
            assert!(set_res.is_ok());
            db.close().await;
        }

        let second = Database::connect_and_migrate(&cfg).await;
        assert!(second.is_ok());
        if let Ok(db) = second {
            let marker = db.get_meta("install_marker").await;
            assert!(matches!(marker, Ok(Some(ref v)) if v == "persisted-value-1"));

            let app_name = db.get_meta("app_name").await;
            assert!(matches!(app_name, Ok(Some(ref v)) if v == "OPEN"));

            let integrity = db.integrity_check().await;
            assert!(matches!(integrity, Ok(ref r) if r.ok));

            db.close().await;
        }
    }
}
