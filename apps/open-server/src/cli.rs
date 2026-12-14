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
    /// Start the OPEN HTTP gateway server.
    Serve(ServeArgs),
    /// Run diagnostic checks on configuration, storage, permissions, and network bind.
    Doctor(DoctorArgs),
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
