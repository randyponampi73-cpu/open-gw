use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use open_config::ConfigOverrides;
use open_core::{AppMode, BINARY_NAME, VERSION};

/// OPEN (`open-gw`) — Self-hosted Universal AI Gateway, Multi-Provider Router & Shared Conversation Platform.
#[derive(Debug, Parser)]
#[command(
    name = BINARY_NAME,
    version = VERSION,
    about = "OPEN — Self-hosted Universal AI Gateway, Multi-Provider Router & Shared Conversation Platform",
    long_about = None,
    propagate_version = true
)]
pub struct Cli {
    /// Path to a TOML configuration file (overrides OPEN_CONFIG and OS default path).
    #[arg(short = 'c', long = "config", global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Interactive or scripted first-time setup: initializes master key, SQLite DB, admin account, default workspace, and default project.
    Setup(SetupArgs),
    /// Start the OPEN HTTP gateway server.
    Serve(ServeArgs),
    /// Run non-mutating diagnostic checks on configuration, storage, permissions, master key, and network bind.
    Doctor(DoctorArgs),
    /// Manage OPEN API keys and master encryption key rotation.
    Keys(KeysArgs),
    /// Inspect built-in provider catalog and test configured provider connections.
    Providers(ProvidersArgs),
    /// Inspect discovered models and capability descriptors.
    Models(ModelsArgs),
    /// Print non-mutating runtime status of storage, initialization, and security posture.
    Status(StatusArgs),
    /// Create live-safe SQLite backups or restore from a verified backup snapshot.
    Backup(BackupArgs),
    /// Inspect effective resolved configuration (with secrets redacted).
    Config(ConfigArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliMode {
    Local,
    Server,
}

impl From<CliMode> for AppMode {
    fn from(value: CliMode) -> Self {
        match value {
            CliMode::Local => Self::Local,
            CliMode::Server => Self::Server,
        }
    }
}

#[derive(Debug, Args)]
pub struct SetupArgs {
    /// Operating mode to configure against (`local` or `server`).
    #[arg(long, value_enum)]
    pub mode: Option<CliMode>,

    /// Directory where OPEN stores its SQLite database and 0600 master key file.
    #[arg(long, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    /// Initial administrator username (3..=64 ASCII chars).
    #[arg(long, default_value = "admin")]
    pub username: String,

    /// Optional administrator email address.
    #[arg(long)]
    pub email: Option<String>,

    /// Default workspace display name.
    #[arg(long, default_value = "Default Workspace")]
    pub workspace_name: String,

    /// Default project display name.
    #[arg(long, default_value = "Default Project")]
    pub project_name: String,

    /// Read the administrator password from stdin instead of prompting interactively (never pass passwords as CLI flags).
    #[arg(long)]
    pub password_stdin: bool,
}

impl SetupArgs {
    #[must_use]
    pub fn to_overrides(&self) -> ConfigOverrides {
        ConfigOverrides {
            mode: self.mode.map(AppMode::from),
            bind: None,
            data_dir: self.data_dir.clone(),
        }
    }
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Operating mode: 'local' (loopback only, default) or 'server' (explicit network deployment).
    #[arg(long, value_enum)]
    pub mode: Option<CliMode>,

    /// Socket address to bind, e.g. 127.0.0.1:8080.
    #[arg(long, value_name = "HOST:PORT")]
    pub bind: Option<String>,

    /// Directory where OPEN stores its SQLite database and runtime state.
    #[arg(long, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,
}

impl ServeArgs {
    #[must_use]
    pub fn into_overrides(self) -> ConfigOverrides {
        ConfigOverrides {
            mode: self.mode.map(AppMode::from),
            bind: self.bind,
            data_dir: self.data_dir,
        }
    }
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Operating mode to validate against.
    #[arg(long, value_enum)]
    pub mode: Option<CliMode>,

    /// Socket address to validate.
    #[arg(long, value_name = "HOST:PORT")]
    pub bind: Option<String>,

    /// Data directory to inspect.
    #[arg(long, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    /// Output diagnostics as machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

impl DoctorArgs {
    #[must_use]
    pub fn into_overrides(&self) -> ConfigOverrides {
        ConfigOverrides {
            mode: self.mode.map(AppMode::from),
            bind: self.bind.clone(),
            data_dir: self.data_dir.clone(),
        }
    }
}

#[derive(Debug, Args)]
pub struct KeysArgs {
    /// Data directory override.
    #[arg(long, global = true, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: KeysCommand,
}

#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Create a new OPEN API key (`sk-open-...`) for a project. The secret is shown ONCE.
    Create {
        /// Project slug or ID within the default workspace.
        #[arg(long, default_value = "default")]
        project: String,

        /// Human-readable label for this API key.
        #[arg(long)]
        name: String,

        /// Optional scopes (may be repeated; defaults to standard gateway scopes).
        #[arg(long = "scope")]
        scopes: Vec<String>,

        /// Optional expiry in days from now.
        #[arg(long)]
        expires_days: Option<u64>,
    },
    /// List API keys for a project (never displays secrets or hashes).
    List {
        /// Project slug or ID within the default workspace.
        #[arg(long, default_value = "default")]
        project: String,
    },
    /// Revoke an existing API key by key ID or lookup ID.
    Revoke {
        /// Key ID (`key_...`) or lookup ID (16 hex chars).
        key_id: String,

        /// Confirm destructive revocation without interactive prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Rotate the master encryption key and atomically re-encrypt all stored secrets.
    RotateMaster {
        /// Key version identifier for the new master key (e.g. `v2`).
        #[arg(long)]
        new_key_id: Option<String>,

        /// Confirm master key rotation without interactive prompt.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct ProvidersArgs {
    /// Data directory override.
    #[arg(long, global = true, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: ProvidersCommand,
}

#[derive(Debug, Subcommand)]
pub enum ProvidersCommand {
    /// List built-in providers with official integration status and workspace connection status.
    List,
    /// Test an active provider connection in the default workspace.
    Test {
        /// Provider ID (e.g. `openai`).
        provider_id: String,
    },
}

#[derive(Debug, Args)]
pub struct ModelsArgs {
    /// Data directory override.
    #[arg(long, global = true, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: ModelsCommand,
}

#[derive(Debug, Subcommand)]
pub enum ModelsCommand {
    /// List discovered models and capabilities for the default workspace.
    List {
        /// Optional provider ID filter.
        #[arg(long)]
        provider: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Data directory override.
    #[arg(long, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    /// Output status as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BackupArgs {
    /// Data directory override.
    #[arg(long, global = true, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: BackupCommand,
}

#[derive(Debug, Subcommand)]
pub enum BackupCommand {
    /// Create a live-safe SQLite backup using VACUUM INTO and verify integrity_check.
    Create {
        /// Destination file path (defaults to `<data_dir>/backups/open-backup-<ts>.db`).
        #[arg(short = 'o', long = "output", value_name = "PATH")]
        output: Option<PathBuf>,
    },
    /// Verify and restore an OPEN SQLite backup snapshot (stop running `open-gw serve` first).
    Restore {
        /// Path to the verified `.db` backup file.
        backup_path: PathBuf,

        /// Confirm destructive database replacement without interactive prompt.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    /// Data directory override.
    #[arg(long, global = true, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: ConfigCommand,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Print effective layered configuration (never includes master key or API secrets).
    Show {
        /// Output as JSON instead of human-readable summary.
        #[arg(long)]
        json: bool,
    },
}
