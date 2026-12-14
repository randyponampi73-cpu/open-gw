//! SQLite storage pool, migration runner, health checks, and integrity verification for OPEN.

pub mod db;
pub mod error;

pub use db::{Database, IntegrityReport, MIGRATOR};
pub use error::StorageError;
