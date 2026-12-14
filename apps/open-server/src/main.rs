use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use open_config::{ConfigLoader, SystemEnv};
use open_core::{AppMode, BINARY_NAME, VERSION};
use open_server::cli::{Cli, Command};
use open_server::doctor::run_doctor;
use open_server::http::{AppState, os_shutdown_signal, serve_with_shutdown};
use open_server::logging::init_logging;
use open_storage::Database;
use tokio::net::TcpListener;
use tracing::{error, info, warn};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Serve(args) => run_serve(cli.config.as_deref(), args.into_overrides()).await,
        Command::Doctor(args) => {
            let overrides = args.into_overrides();
            let report = run_doctor(cli.config.as_deref(), &SystemEnv, overrides).await;
            if args.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(err) => {
                        eprintln!("error: failed to serialize doctor report: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                print!("{}", report.format_human());
            }

            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

async fn run_serve(
    config_path: Option<&std::path::Path>,
    overrides: open_config::ConfigOverrides,
) -> ExitCode {
    let loaded = match ConfigLoader::load(config_path, &SystemEnv, overrides) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("error: configuration failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let config = loaded.config;
    init_logging(&config.logging);

    info!(
        service = BINARY_NAME,
        version = VERSION,
        mode = %config.mode,
        bind = %config.server.bind,
        config_file = ?loaded.config_file,
        "Starting OPEN gateway"
    );

    if config.mode == AppMode::Server && config.is_public_bind() {
        warn!(
            bind = %config.server.bind,
            "Server Mode is binding to a non-loopback address without built-in TLS; ensure HTTPS termination via reverse proxy"
        );
    }

    let db = match Database::connect_and_migrate(&config.storage).await {
        Ok(db) => db,
        Err(err) => {
            error!(error = %err, "Failed to initialize SQLite storage");
            eprintln!("error: storage initialization failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind(config.server.bind).await {
        Ok(listener) => listener,
        Err(err) => {
            error!(bind = %config.server.bind, error = %err, "Failed to bind TCP listener");
            eprintln!(
                "error: failed to bind HTTP server on {}: {err}",
                config.server.bind
            );
            db.close().await;
            return ExitCode::FAILURE;
        }
    };

    let state = AppState::new(db, config.mode);
    let shutdown_timeout = Duration::from_secs(config.server.shutdown_timeout_secs);

    if let Err(err) =
        serve_with_shutdown(listener, state, shutdown_timeout, os_shutdown_signal()).await
    {
        error!(error = %err, "HTTP server exited with error");
        eprintln!("error: server exited abnormally: {err}");
        return ExitCode::FAILURE;
    }

    info!("OPEN gateway shut down cleanly");
    ExitCode::SUCCESS
}
