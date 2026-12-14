use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use open_core::AppMode;
use serde::{Deserialize, Serialize};

use crate::ConfigError;

/// Default local bind address per PRD Section 15 (`127.0.0.1:8080`).
pub const DEFAULT_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

pub const DEFAULT_MAX_CONNECTIONS: u32 = 8;
pub const MIN_MAX_CONNECTIONS: u32 = 1;
pub const MAX_MAX_CONNECTIONS: u32 = 64;

pub const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;
pub const MIN_BUSY_TIMEOUT_MS: u64 = 100;
pub const MAX_BUSY_TIMEOUT_MS: u64 = 60_000;

pub const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u64 = 15;
pub const MIN_SHUTDOWN_TIMEOUT_SECS: u64 = 1;
pub const MAX_SHUTDOWN_TIMEOUT_SECS: u64 = 300;

pub const DEFAULT_SESSION_TTL_HOURS: u64 = 168;
pub const MIN_SESSION_TTL_HOURS: u64 = 1;
pub const MAX_SESSION_TTL_HOURS: u64 = 720;

pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;
pub const MIN_MAX_BODY_BYTES: usize = 1_024;
pub const MAX_MAX_BODY_BYTES: usize = 16 * 1_048_576;

pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
pub const MIN_REQUEST_TIMEOUT_SECS: u64 = 1;
pub const MAX_REQUEST_TIMEOUT_SECS: u64 = 300;

pub const DEFAULT_RATE_LIMIT_RPM: u32 = 120;
pub const MIN_RATE_LIMIT_RPM: u32 = 1;
pub const MAX_RATE_LIMIT_RPM: u32 = 100_000;

/// Supported log verbosity levels (PRD Section 15: ERROR..TRACE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            other => Err(format!(
                "unsupported log level '{other}'; expected one of: error, warn, info, debug, trace"
            )),
        }
    }
}

/// Supported log output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Pretty,
    Json,
}

impl LogFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pretty => "pretty",
            Self::Json => "json",
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pretty" => Ok(Self::Pretty),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "unsupported log format '{other}'; expected 'pretty' or 'json'"
            )),
        }
    }
}

/// HTTP server runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    pub shutdown_timeout_secs: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND_ADDR,
            shutdown_timeout_secs: DEFAULT_SHUTDOWN_TIMEOUT_SECS,
        }
    }
}

/// SQLite storage configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
    pub database_path: Option<PathBuf>,
    pub max_connections: u32,
    pub busy_timeout_ms: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self::default_for_env(&SystemEnv)
    }
}

impl StorageConfig {
    #[must_use]
    pub fn default_for_env(env: &impl EnvSource) -> Self {
        Self {
            data_dir: default_data_dir_from_env(env),
            database_path: None,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            busy_timeout_ms: DEFAULT_BUSY_TIMEOUT_MS,
        }
    }

    /// Returns the resolved SQLite database file path.
    #[must_use]
    pub fn resolved_database_path(&self) -> PathBuf {
        match &self.database_path {
            Some(path) if path.is_absolute() => path.clone(),
            Some(relative) => self.data_dir.join(relative),
            None => self.data_dir.join("open.db"),
        }
    }
}

/// Security and HTTP hardening configuration (never contains plaintext secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Optional path to a `0600` master key file (defaults to `<data_dir>/master.key` when `OPEN_MASTER_KEY` is unset).
    pub master_key_file: Option<PathBuf>,
    /// Session lifetime in hours.
    pub session_ttl_hours: u64,
    /// Whether session cookies include the `Secure` attribute. Defaults to `false` in Local Mode and `true` in Server Mode.
    pub cookie_secure: Option<bool>,
    /// Maximum allowed HTTP request body size in bytes.
    pub max_body_bytes: usize,
    /// Maximum HTTP request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Explicit CORS/Origin allowlist for Server Mode (empty = disallow cross-origin requests).
    pub allowed_origins: Vec<String>,
    /// Per-client sliding-window request limit per minute.
    pub rate_limit_rpm: u32,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            master_key_file: None,
            session_ttl_hours: DEFAULT_SESSION_TTL_HOURS,
            cookie_secure: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            allowed_origins: Vec::new(),
            rate_limit_rpm: DEFAULT_RATE_LIMIT_RPM,
        }
    }
}

impl SecurityConfig {
    /// Returns the resolved master key file path (outside the SQLite database).
    #[must_use]
    pub fn resolved_master_key_file(&self, data_dir: &Path) -> PathBuf {
        match &self.master_key_file {
            Some(path) if path.is_absolute() => path.clone(),
            Some(relative) => data_dir.join(relative),
            None => data_dir.join("master.key"),
        }
    }

    /// Returns whether session cookies must carry `Secure` for the given operating mode.
    #[must_use]
    pub fn effective_cookie_secure(&self, mode: AppMode) -> bool {
        self.cookie_secure.unwrap_or(mode == AppMode::Server)
    }
}

/// Logging configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub level: LogLevel,
    pub format: LogFormat,
}

/// Complete, validated OPEN application configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OpenConfig {
    pub mode: AppMode,
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub security: SecurityConfig,
    pub logging: LoggingConfig,
}

impl OpenConfig {
    /// Constructs defaults using the provided [`EnvSource`] without touching host `SystemEnv`.
    #[must_use]
    pub fn default_for_env(env: &impl EnvSource) -> Self {
        Self {
            mode: AppMode::default(),
            server: ServerConfig::default(),
            storage: StorageConfig::default_for_env(env),
            security: SecurityConfig::default(),
            logging: LoggingConfig::default(),
        }
    }

    /// Validates all configuration invariants and security defaults.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.mode == AppMode::Local && !self.server.bind.ip().is_loopback() {
            return Err(ConfigError::UnsafeLocalBind {
                bind: self.server.bind.to_string(),
            });
        }

        if !(MIN_SHUTDOWN_TIMEOUT_SECS..=MAX_SHUTDOWN_TIMEOUT_SECS)
            .contains(&self.server.shutdown_timeout_secs)
        {
            return Err(ConfigError::InvalidValue {
                field: "server.shutdown_timeout_secs",
                source_name: "config".to_owned(),
                detail: format!(
                    "must be between {MIN_SHUTDOWN_TIMEOUT_SECS} and {MAX_SHUTDOWN_TIMEOUT_SECS}, got {}",
                    self.server.shutdown_timeout_secs
                ),
            });
        }

        if !(MIN_MAX_CONNECTIONS..=MAX_MAX_CONNECTIONS).contains(&self.storage.max_connections) {
            return Err(ConfigError::InvalidValue {
                field: "storage.max_connections",
                source_name: "config".to_owned(),
                detail: format!(
                    "must be between {MIN_MAX_CONNECTIONS} and {MAX_MAX_CONNECTIONS} for SQLite pool stability, got {}",
                    self.storage.max_connections
                ),
            });
        }

        if !(MIN_BUSY_TIMEOUT_MS..=MAX_BUSY_TIMEOUT_MS).contains(&self.storage.busy_timeout_ms) {
            return Err(ConfigError::InvalidValue {
                field: "storage.busy_timeout_ms",
                source_name: "config".to_owned(),
                detail: format!(
                    "must be between {MIN_BUSY_TIMEOUT_MS} and {MAX_BUSY_TIMEOUT_MS}, got {}",
                    self.storage.busy_timeout_ms
                ),
            });
        }

        if self.storage.data_dir.as_os_str().is_empty() {
            return Err(ConfigError::InvalidDataDir {
                path: self.storage.data_dir.clone(),
                detail: "data_dir cannot be empty; provide a directory path".to_owned(),
            });
        }

        if self.storage.data_dir.exists() && self.storage.data_dir.is_file() {
            return Err(ConfigError::InvalidDataDir {
                path: self.storage.data_dir.clone(),
                detail: "path points to an existing regular file instead of a directory".to_owned(),
            });
        }

        if let Some(ref raw_db_path) = self.storage.database_path
            && raw_db_path.as_os_str().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "storage.database_path",
                source_name: "config".to_owned(),
                detail: "database_path cannot be empty; omit it to use <data_dir>/open.db"
                    .to_owned(),
            });
        }

        let db_path = self.storage.resolved_database_path();
        if db_path.exists() && db_path.is_dir() {
            return Err(ConfigError::InvalidValue {
                field: "storage.database_path",
                source_name: "config".to_owned(),
                detail: format!(
                    "database path '{}' points to a directory instead of a file",
                    db_path.display()
                ),
            });
        }

        if let Some(ref key_file) = self.security.master_key_file
            && key_file.as_os_str().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "security.master_key_file",
                source_name: "config".to_owned(),
                detail: "master_key_file cannot be empty; omit it to use <data_dir>/master.key"
                    .to_owned(),
            });
        }

        if !(MIN_SESSION_TTL_HOURS..=MAX_SESSION_TTL_HOURS)
            .contains(&self.security.session_ttl_hours)
        {
            return Err(ConfigError::InvalidValue {
                field: "security.session_ttl_hours",
                source_name: "config".to_owned(),
                detail: format!(
                    "must be between {MIN_SESSION_TTL_HOURS} and {MAX_SESSION_TTL_HOURS}, got {}",
                    self.security.session_ttl_hours
                ),
            });
        }

        if !(MIN_MAX_BODY_BYTES..=MAX_MAX_BODY_BYTES).contains(&self.security.max_body_bytes) {
            return Err(ConfigError::InvalidValue {
                field: "security.max_body_bytes",
                source_name: "config".to_owned(),
                detail: format!(
                    "must be between {MIN_MAX_BODY_BYTES} and {MAX_MAX_BODY_BYTES}, got {}",
                    self.security.max_body_bytes
                ),
            });
        }

        if !(MIN_REQUEST_TIMEOUT_SECS..=MAX_REQUEST_TIMEOUT_SECS)
            .contains(&self.security.request_timeout_secs)
        {
            return Err(ConfigError::InvalidValue {
                field: "security.request_timeout_secs",
                source_name: "config".to_owned(),
                detail: format!(
                    "must be between {MIN_REQUEST_TIMEOUT_SECS} and {MAX_REQUEST_TIMEOUT_SECS}, got {}",
                    self.security.request_timeout_secs
                ),
            });
        }

        if !(MIN_RATE_LIMIT_RPM..=MAX_RATE_LIMIT_RPM).contains(&self.security.rate_limit_rpm) {
            return Err(ConfigError::InvalidValue {
                field: "security.rate_limit_rpm",
                source_name: "config".to_owned(),
                detail: format!(
                    "must be between {MIN_RATE_LIMIT_RPM} and {MAX_RATE_LIMIT_RPM}, got {}",
                    self.security.rate_limit_rpm
                ),
            });
        }

        for origin in &self.security.allowed_origins {
            if origin == "*" {
                return Err(ConfigError::InvalidValue {
                    field: "security.allowed_origins",
                    source_name: "config".to_owned(),
                    detail: "wildcard '*' is forbidden; specify explicit origin URLs (e.g. https://open.example.com)".to_owned(),
                });
            }
            if !(origin.starts_with("http://") || origin.starts_with("https://")) {
                return Err(ConfigError::InvalidValue {
                    field: "security.allowed_origins",
                    source_name: "config".to_owned(),
                    detail: format!("origin '{origin}' must start with http:// or https://"),
                });
            }
        }

        Ok(())
    }

    /// Returns whether the server is configured to bind a non-loopback interface.
    #[must_use]
    pub fn is_public_bind(&self) -> bool {
        !self.server.bind.ip().is_loopback()
    }
}

/// Result of loading configuration, including metadata about which config file (if any) was loaded.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: OpenConfig,
    pub config_file: Option<PathBuf>,
}

/// CLI or programmatic overrides applied on top of TOML and environment variables.
#[derive(Debug, Clone, Default)]
pub struct ConfigOverrides {
    pub mode: Option<AppMode>,
    pub bind: Option<String>,
    pub data_dir: Option<PathBuf>,
}

/// Abstraction over environment variables so config loading is deterministic and 100% safe to test
/// without mutating process-global state.
pub trait EnvSource {
    fn get(&self, key: &str) -> Option<String>;
}

/// Reads environment variables from `std::env::var`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemEnv;

impl EnvSource for SystemEnv {
    fn get(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

/// In-memory environment map for unit tests.
#[derive(Debug, Default, Clone)]
pub struct MapEnv(pub BTreeMap<String, String>);

impl EnvSource for MapEnv {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key).cloned()
    }
}

/// Loads [`OpenConfig`] in deterministic precedence order:
/// defaults -> TOML file -> environment variables -> CLI overrides -> validation.
pub struct ConfigLoader;

impl ConfigLoader {
    pub fn load(
        explicit_config_path: Option<&Path>,
        env: &impl EnvSource,
        overrides: ConfigOverrides,
    ) -> Result<LoadedConfig, ConfigError> {
        // Resolve all defaults strictly through the injected EnvSource (Fixes Audit F-02).
        let mut config = OpenConfig::default_for_env(env);

        // 1. Resolve optional config file path (CLI flag > OPEN_CONFIG > default OS config path if present).
        let (config_file, required) = if let Some(path) = explicit_config_path {
            (Some(path.to_path_buf()), true)
        } else if let Some(env_path) = env
            .get("OPEN_CONFIG")
            .filter(|value| !value.trim().is_empty())
        {
            (Some(PathBuf::from(env_path)), true)
        } else {
            let candidate = default_config_file_path_from_env(env);
            if candidate.as_ref().is_some_and(|p| p.exists()) {
                (candidate, false)
            } else {
                (None, false)
            }
        };

        let loaded_path = if let Some(path) = config_file {
            if !path.exists() {
                if required {
                    return Err(ConfigError::FileNotFound { path });
                }
                None
            } else {
                let raw_text =
                    std::fs::read_to_string(&path).map_err(|source| ConfigError::ReadFailed {
                        path: path.clone(),
                        source,
                    })?;
                let parsed: PartialConfig =
                    toml::from_str(&raw_text).map_err(|err| ConfigError::ParseToml {
                        path: path.clone(),
                        message: err.to_string(),
                    })?;
                apply_partial(&mut config, parsed, &path.display().to_string())?;
                Some(path)
            }
        } else {
            None
        };

        // 2. Apply environment variable overrides.
        apply_env(&mut config, env)?;

        // 3. Apply explicit CLI overrides.
        if let Some(mode) = overrides.mode {
            config.mode = mode;
        }
        if let Some(bind_str) = overrides.bind {
            config.server.bind = parse_socket_addr(&bind_str, "server.bind", "--bind")?;
        }
        if let Some(data_dir) = overrides.data_dir {
            config.storage.data_dir = data_dir;
        }

        // 4. Validate final configuration.
        config.validate()?;

        Ok(LoadedConfig {
            config,
            config_file: loaded_path,
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialConfig {
    mode: Option<String>,
    server: Option<PartialServerConfig>,
    storage: Option<PartialStorageConfig>,
    security: Option<PartialSecurityConfig>,
    logging: Option<PartialLoggingConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialServerConfig {
    bind: Option<String>,
    shutdown_timeout_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialStorageConfig {
    data_dir: Option<PathBuf>,
    database_path: Option<PathBuf>,
    max_connections: Option<u32>,
    busy_timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialSecurityConfig {
    master_key_file: Option<PathBuf>,
    session_ttl_hours: Option<u64>,
    cookie_secure: Option<bool>,
    max_body_bytes: Option<usize>,
    request_timeout_secs: Option<u64>,
    allowed_origins: Option<Vec<String>>,
    rate_limit_rpm: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialLoggingConfig {
    level: Option<String>,
    format: Option<String>,
}

fn apply_partial(
    config: &mut OpenConfig,
    partial: PartialConfig,
    source_name: &str,
) -> Result<(), ConfigError> {
    if let Some(mode_str) = partial.mode {
        config.mode = mode_str
            .parse::<AppMode>()
            .map_err(|detail| ConfigError::InvalidValue {
                field: "mode",
                source_name: source_name.to_owned(),
                detail,
            })?;
    }

    if let Some(server) = partial.server {
        if let Some(bind_str) = server.bind {
            config.server.bind = parse_socket_addr(&bind_str, "server.bind", source_name)?;
        }
        if let Some(timeout) = server.shutdown_timeout_secs {
            config.server.shutdown_timeout_secs = timeout;
        }
    }

    if let Some(storage) = partial.storage {
        if let Some(data_dir) = storage.data_dir {
            config.storage.data_dir = data_dir;
        }
        if let Some(database_path) = storage.database_path {
            config.storage.database_path = Some(database_path);
        }
        if let Some(max_connections) = storage.max_connections {
            config.storage.max_connections = max_connections;
        }
        if let Some(busy_timeout_ms) = storage.busy_timeout_ms {
            config.storage.busy_timeout_ms = busy_timeout_ms;
        }
    }

    if let Some(security) = partial.security {
        if let Some(master_key_file) = security.master_key_file {
            config.security.master_key_file = Some(master_key_file);
        }
        if let Some(ttl) = security.session_ttl_hours {
            config.security.session_ttl_hours = ttl;
        }
        if let Some(cookie_secure) = security.cookie_secure {
            config.security.cookie_secure = Some(cookie_secure);
        }
        if let Some(max_body_bytes) = security.max_body_bytes {
            config.security.max_body_bytes = max_body_bytes;
        }
        if let Some(request_timeout_secs) = security.request_timeout_secs {
            config.security.request_timeout_secs = request_timeout_secs;
        }
        if let Some(origins) = security.allowed_origins {
            config.security.allowed_origins = origins
                .into_iter()
                .map(|o| o.trim().trim_end_matches('/').to_owned())
                .filter(|o| !o.is_empty())
                .collect();
        }
        if let Some(rate_limit_rpm) = security.rate_limit_rpm {
            config.security.rate_limit_rpm = rate_limit_rpm;
        }
    }

    if let Some(logging) = partial.logging {
        if let Some(level_str) = logging.level {
            config.logging.level =
                level_str
                    .parse::<LogLevel>()
                    .map_err(|detail| ConfigError::InvalidValue {
                        field: "logging.level",
                        source_name: source_name.to_owned(),
                        detail,
                    })?;
        }
        if let Some(format_str) = logging.format {
            config.logging.format =
                format_str
                    .parse::<LogFormat>()
                    .map_err(|detail| ConfigError::InvalidValue {
                        field: "logging.format",
                        source_name: source_name.to_owned(),
                        detail,
                    })?;
        }
    }

    Ok(())
}

fn apply_env(config: &mut OpenConfig, env: &impl EnvSource) -> Result<(), ConfigError> {
    if let Some(val) = non_empty(env.get("OPEN_MODE")) {
        config.mode = val
            .parse::<AppMode>()
            .map_err(|detail| ConfigError::InvalidValue {
                field: "mode",
                source_name: "env OPEN_MODE".to_owned(),
                detail,
            })?;
    }

    if let Some(val) = non_empty(env.get("OPEN_BIND")) {
        config.server.bind = parse_socket_addr(&val, "server.bind", "env OPEN_BIND")?;
    }

    if let Some(val) = non_empty(env.get("OPEN_SHUTDOWN_TIMEOUT_SECS")) {
        config.server.shutdown_timeout_secs =
            val.parse::<u64>().map_err(|_| ConfigError::InvalidValue {
                field: "server.shutdown_timeout_secs",
                source_name: "env OPEN_SHUTDOWN_TIMEOUT_SECS".to_owned(),
                detail: format!("expected positive integer seconds, got '{val}'"),
            })?;
    }

    if let Some(val) = non_empty(env.get("OPEN_DATA_DIR")) {
        config.storage.data_dir = PathBuf::from(val);
    }

    if let Some(val) = non_empty(env.get("OPEN_DATABASE_PATH")) {
        config.storage.database_path = Some(PathBuf::from(val));
    }

    if let Some(val) = non_empty(env.get("OPEN_DATABASE_MAX_CONNECTIONS")) {
        config.storage.max_connections =
            val.parse::<u32>().map_err(|_| ConfigError::InvalidValue {
                field: "storage.max_connections",
                source_name: "env OPEN_DATABASE_MAX_CONNECTIONS".to_owned(),
                detail: format!("expected integer between 1 and 64, got '{val}'"),
            })?;
    }

    if let Some(val) = non_empty(env.get("OPEN_DATABASE_BUSY_TIMEOUT_MS")) {
        config.storage.busy_timeout_ms =
            val.parse::<u64>().map_err(|_| ConfigError::InvalidValue {
                field: "storage.busy_timeout_ms",
                source_name: "env OPEN_DATABASE_BUSY_TIMEOUT_MS".to_owned(),
                detail: format!("expected integer milliseconds, got '{val}'"),
            })?;
    }

    if let Some(val) = non_empty(env.get("OPEN_MASTER_KEY_FILE")) {
        config.security.master_key_file = Some(PathBuf::from(val));
    }

    if let Some(val) = non_empty(env.get("OPEN_SESSION_TTL_HOURS")) {
        config.security.session_ttl_hours =
            val.parse::<u64>().map_err(|_| ConfigError::InvalidValue {
                field: "security.session_ttl_hours",
                source_name: "env OPEN_SESSION_TTL_HOURS".to_owned(),
                detail: format!("expected integer hours between 1 and 720, got '{val}'"),
            })?;
    }

    if let Some(val) = non_empty(env.get("OPEN_COOKIE_SECURE")) {
        config.security.cookie_secure = Some(parse_bool(&val, "OPEN_COOKIE_SECURE")?);
    }

    if let Some(val) = non_empty(env.get("OPEN_MAX_BODY_BYTES")) {
        config.security.max_body_bytes =
            val.parse::<usize>()
                .map_err(|_| ConfigError::InvalidValue {
                    field: "security.max_body_bytes",
                    source_name: "env OPEN_MAX_BODY_BYTES".to_owned(),
                    detail: format!("expected integer byte count, got '{val}'"),
                })?;
    }

    if let Some(val) = non_empty(env.get("OPEN_REQUEST_TIMEOUT_SECS")) {
        config.security.request_timeout_secs =
            val.parse::<u64>().map_err(|_| ConfigError::InvalidValue {
                field: "security.request_timeout_secs",
                source_name: "env OPEN_REQUEST_TIMEOUT_SECS".to_owned(),
                detail: format!("expected integer seconds, got '{val}'"),
            })?;
    }

    if let Some(val) = non_empty(env.get("OPEN_ALLOWED_ORIGINS")) {
        config.security.allowed_origins = val
            .split(',')
            .map(|item| item.trim().trim_end_matches('/').to_owned())
            .filter(|item| !item.is_empty())
            .collect();
    }

    if let Some(val) = non_empty(env.get("OPEN_RATE_LIMIT_RPM")) {
        config.security.rate_limit_rpm =
            val.parse::<u32>().map_err(|_| ConfigError::InvalidValue {
                field: "security.rate_limit_rpm",
                source_name: "env OPEN_RATE_LIMIT_RPM".to_owned(),
                detail: format!("expected positive integer requests/minute, got '{val}'"),
            })?;
    }

    if let Some(val) = non_empty(env.get("OPEN_LOG_LEVEL")) {
        config.logging.level =
            val.parse::<LogLevel>()
                .map_err(|detail| ConfigError::InvalidValue {
                    field: "logging.level",
                    source_name: "env OPEN_LOG_LEVEL".to_owned(),
                    detail,
                })?;
    }

    if let Some(val) = non_empty(env.get("OPEN_LOG_FORMAT")) {
        config.logging.format =
            val.parse::<LogFormat>()
                .map_err(|detail| ConfigError::InvalidValue {
                    field: "logging.format",
                    source_name: "env OPEN_LOG_FORMAT".to_owned(),
                    detail,
                })?;
    }

    Ok(())
}

fn parse_bool(raw: &str, env_name: &str) -> Result<bool, ConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(ConfigError::InvalidValue {
            field: "security.cookie_secure",
            source_name: format!("env {env_name}"),
            detail: format!("expected boolean (true/false), got '{other}'"),
        }),
    }
}

fn non_empty(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn parse_socket_addr(
    raw: &str,
    field: &'static str,
    source_name: &str,
) -> Result<SocketAddr, ConfigError> {
    raw.trim()
        .parse::<SocketAddr>()
        .map_err(|_| ConfigError::InvalidValue {
            field,
            source_name: source_name.to_owned(),
            detail: format!(
                "invalid socket address '{raw}'; expected HOST:PORT such as 127.0.0.1:8080 or [::1]:8080"
            ),
        })
}

/// Returns the OS-standard default data directory for OPEN (XDG on Linux, Application Support on macOS, LOCALAPPDATA on Windows).
#[must_use]
pub fn default_data_dir() -> PathBuf {
    default_data_dir_from_env(&SystemEnv)
}

/// Returns the OS-standard default config file path for OPEN.
#[must_use]
pub fn default_config_file_path() -> Option<PathBuf> {
    default_config_file_path_from_env(&SystemEnv)
}

fn default_data_dir_from_env(env: &impl EnvSource) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(local_app_data) = non_empty(env.get("LOCALAPPDATA")) {
            return PathBuf::from(local_app_data).join("open-gw").join("open");
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = non_empty(env.get("HOME")) {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("io.open-gw.open");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = non_empty(env.get("XDG_DATA_HOME")) {
            return PathBuf::from(xdg).join("open");
        }
        if let Some(home) = non_empty(env.get("HOME")) {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("open");
        }
    }

    let _ = env;
    PathBuf::from(".open-data")
}

fn default_config_file_path_from_env(env: &impl EnvSource) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        if let Some(app_data) = non_empty(env.get("APPDATA")) {
            return Some(
                PathBuf::from(app_data)
                    .join("open-gw")
                    .join("open")
                    .join("config.toml"),
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = non_empty(env.get("HOME")) {
            return Some(
                PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("io.open-gw.open")
                    .join("config.toml"),
            );
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = non_empty(env.get("XDG_CONFIG_HOME")) {
            return Some(PathBuf::from(xdg).join("open").join("config.toml"));
        }
        if let Some(home) = non_empty(env.get("HOME")) {
            return Some(
                PathBuf::from(home)
                    .join(".config")
                    .join("open")
                    .join("config.toml"),
            );
        }
    }

    let _ = env;
    None
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::{NamedTempFile, TempDir};

    use super::*;

    fn empty_env() -> MapEnv {
        MapEnv::default()
    }

    #[test]
    fn default_config_uses_local_mode_and_loopback_8080() {
        let loaded = ConfigLoader::load(None, &empty_env(), ConfigOverrides::default());
        assert!(loaded.is_ok());
        if let Ok(loaded) = loaded {
            let cfg = loaded.config;
            assert_eq!(cfg.mode, AppMode::Local);
            assert_eq!(cfg.server.bind, DEFAULT_BIND_ADDR);
            assert_eq!(cfg.storage.data_dir, PathBuf::from(".open-data"));
            assert_eq!(cfg.storage.max_connections, DEFAULT_MAX_CONNECTIONS);
            assert_eq!(cfg.storage.busy_timeout_ms, DEFAULT_BUSY_TIMEOUT_MS);
            assert_eq!(cfg.logging.level, LogLevel::Info);
            assert_eq!(cfg.logging.format, LogFormat::Pretty);
            assert!(!cfg.security.effective_cookie_secure(AppMode::Local));
            assert!(cfg.security.effective_cookie_secure(AppMode::Server));
        }
    }

    #[test]
    fn config_loader_respects_injected_env_without_leaking_host_env() {
        let tmp = TempDir::new().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else {
            return;
        };

        let cfg_dir = tmp.path().join("xdg-config").join("open");
        let mk_res = std::fs::create_dir_all(&cfg_dir);
        assert!(mk_res.is_ok());
        let cfg_file = cfg_dir.join("config.toml");
        let write_res = std::fs::write(&cfg_file, "[logging]\nlevel = \"debug\"\n");
        assert!(write_res.is_ok());

        let mut env = MapEnv::default();
        env.0.insert(
            "XDG_CONFIG_HOME".to_owned(),
            tmp.path().join("xdg-config").display().to_string(),
        );
        env.0.insert(
            "XDG_DATA_HOME".to_owned(),
            tmp.path().join("xdg-data").display().to_string(),
        );

        let loaded = ConfigLoader::load(None, &env, ConfigOverrides::default());
        assert!(loaded.is_ok());
        if let Ok(loaded) = loaded {
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                assert_eq!(loaded.config_file, Some(cfg_file));
                assert_eq!(
                    loaded.config.storage.data_dir,
                    tmp.path().join("xdg-data").join("open")
                );
                assert_eq!(loaded.config.logging.level, LogLevel::Debug);
            }
        }
    }

    #[test]
    fn loads_toml_and_applies_env_and_cli_precedence() {
        let mut file = NamedTempFile::new().ok();
        assert!(file.is_some());
        if let Some(ref mut f) = file {
            let write_res = writeln!(
                f,
                r#"
mode = "server"

[server]
bind = "127.0.0.1:9000"
shutdown_timeout_secs = 20

[storage]
data_dir = "/tmp/open-toml-data"
max_connections = 12
busy_timeout_ms = 3000

[security]
session_ttl_hours = 48
max_body_bytes = 524288
request_timeout_secs = 25
rate_limit_rpm = 60
allowed_origins = ["https://app.example.com/"]

[logging]
level = "debug"
format = "json"
"#
            );
            assert!(write_res.is_ok());
        }

        let mut env = MapEnv::default();
        env.0
            .insert("OPEN_BIND".to_owned(), "127.0.0.1:9100".to_owned());
        env.0.insert("OPEN_LOG_LEVEL".to_owned(), "warn".to_owned());
        env.0
            .insert("OPEN_DATABASE_PATH".to_owned(), "custom.db".to_owned());
        env.0
            .insert("OPEN_COOKIE_SECURE".to_owned(), "false".to_owned());

        let overrides = ConfigOverrides {
            bind: Some("127.0.0.1:9200".to_owned()),
            ..ConfigOverrides::default()
        };

        let path = file.as_ref().map(NamedTempFile::path);
        let loaded = ConfigLoader::load(path, &env, overrides);
        assert!(loaded.is_ok());
        if let Ok(loaded) = loaded {
            assert_eq!(loaded.config.mode, AppMode::Server);
            assert_eq!(loaded.config.server.bind.port(), 9200);
            assert_eq!(loaded.config.server.shutdown_timeout_secs, 20);
            assert_eq!(loaded.config.storage.max_connections, 12);
            assert_eq!(
                loaded.config.storage.resolved_database_path(),
                PathBuf::from("/tmp/open-toml-data/custom.db")
            );
            assert_eq!(loaded.config.security.session_ttl_hours, 48);
            assert_eq!(loaded.config.security.max_body_bytes, 524_288);
            assert_eq!(loaded.config.security.rate_limit_rpm, 60);
            assert_eq!(
                loaded.config.security.allowed_origins,
                vec!["https://app.example.com".to_owned()]
            );
            assert!(
                !loaded
                    .config
                    .security
                    .effective_cookie_secure(AppMode::Server)
            );
            assert_eq!(loaded.config.logging.level, LogLevel::Warn);
            assert_eq!(loaded.config.logging.format, LogFormat::Json);
        }
    }

    #[test]
    fn rejects_non_loopback_bind_in_local_mode() {
        let overrides = ConfigOverrides {
            mode: Some(AppMode::Local),
            bind: Some("0.0.0.0:8080".to_owned()),
            ..ConfigOverrides::default()
        };
        let err = ConfigLoader::load(None, &empty_env(), overrides);
        assert!(matches!(err, Err(ConfigError::UnsafeLocalBind { .. })));
    }

    #[test]
    fn allows_non_loopback_bind_in_server_mode() {
        let overrides = ConfigOverrides {
            mode: Some(AppMode::Server),
            bind: Some("0.0.0.0:8080".to_owned()),
            ..ConfigOverrides::default()
        };
        let loaded = ConfigLoader::load(None, &empty_env(), overrides);
        assert!(loaded.is_ok());
        if let Ok(loaded) = loaded {
            assert!(loaded.config.is_public_bind());
        }
    }

    #[test]
    fn rejects_empty_database_path_in_toml() {
        let mut file = NamedTempFile::new().ok();
        assert!(file.is_some());
        if let Some(ref mut f) = file {
            let write_res = writeln!(f, "[storage]\ndatabase_path = \"\"");
            assert!(write_res.is_ok());
        }
        let path = file.as_ref().map(NamedTempFile::path);
        let err = ConfigLoader::load(path, &empty_env(), ConfigOverrides::default());
        assert!(matches!(
            err,
            Err(ConfigError::InvalidValue {
                field: "storage.database_path",
                ..
            })
        ));
    }

    #[test]
    fn rejects_wildcard_cors_origin() {
        let mut env = MapEnv::default();
        env.0
            .insert("OPEN_ALLOWED_ORIGINS".to_owned(), "*".to_owned());
        let err = ConfigLoader::load(None, &env, ConfigOverrides::default());
        assert!(matches!(
            err,
            Err(ConfigError::InvalidValue {
                field: "security.allowed_origins",
                ..
            })
        ));
    }

    #[test]
    fn rejects_unknown_toml_keys_with_actionable_error() {
        let mut file = NamedTempFile::new().ok();
        assert!(file.is_some());
        if let Some(ref mut f) = file {
            let write_res = writeln!(f, "unknown_key = true");
            assert!(write_res.is_ok());
        }
        let path = file.as_ref().map(NamedTempFile::path);
        let err = ConfigLoader::load(path, &empty_env(), ConfigOverrides::default());
        assert!(matches!(err, Err(ConfigError::ParseToml { .. })));
    }

    #[test]
    fn rejects_missing_explicit_config_file() {
        let missing = PathBuf::from("/tmp/definitely-missing-open-config-12345.toml");
        let err = ConfigLoader::load(Some(&missing), &empty_env(), ConfigOverrides::default());
        assert!(matches!(err, Err(ConfigError::FileNotFound { .. })));
    }

    #[test]
    fn rejects_out_of_range_pool_connections() {
        let mut env = MapEnv::default();
        env.0
            .insert("OPEN_DATABASE_MAX_CONNECTIONS".to_owned(), "0".to_owned());
        let err = ConfigLoader::load(None, &env, ConfigOverrides::default());
        assert!(matches!(
            err,
            Err(ConfigError::InvalidValue {
                field: "storage.max_connections",
                ..
            })
        ));
    }

    #[test]
    fn rejects_invalid_bind_address_syntax() {
        let overrides = ConfigOverrides {
            bind: Some("not-a-socket-addr".to_owned()),
            ..ConfigOverrides::default()
        };
        let err = ConfigLoader::load(None, &empty_env(), overrides);
        assert!(matches!(
            err,
            Err(ConfigError::InvalidValue {
                field: "server.bind",
                ..
            })
        ));
    }
}
