use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use open_auth::AuthService;
use open_config::{ConfigLoader, ConfigOverrides, EnvSource, SystemEnv};
use open_core::{AppMode, BINARY_NAME, VERSION};
use open_identity::{IdentityService, SetupRequest};
use open_oauth::ProviderConnectionService;
use open_provider::ProviderRegistry;
use open_security::{
    KeyRing, MasterKey, MasterKeySource, generate_master_key_file, write_key_ring_file,
};
use open_server::cli::{
    Cli, Command, KeysArgs, KeysCommand, ModelsArgs, ModelsCommand, ProvidersArgs,
    ProvidersCommand, SetupArgs,
};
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
        Command::Setup(args) => run_setup(cli.config.as_deref(), args).await,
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
        Command::Keys(args) => run_keys(cli.config.as_deref(), args).await,
        Command::Providers(args) => run_providers(cli.config.as_deref(), args).await,
        Command::Models(args) => run_models(cli.config.as_deref(), args).await,
    }
}

async fn run_setup(config_path: Option<&Path>, args: SetupArgs) -> ExitCode {
    let loaded = match ConfigLoader::load(config_path, &SystemEnv, args.to_overrides()) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("error: configuration failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let config = loaded.config;

    let password = match read_setup_password(args.password_stdin) {
        Ok(pw) => pw,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let db = match Database::connect_and_migrate(&config.storage).await {
        Ok(db) => db,
        Err(err) => {
            eprintln!("error: storage initialization failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Prepare or load master key (never stored inside SQLite).
    let env_key = SystemEnv.get("OPEN_MASTER_KEY");
    let key_file = config
        .security
        .resolved_master_key_file(&config.storage.data_dir);
    let keyring = match KeyRing::load(env_key.as_deref(), &key_file) {
        Ok(ring) => ring,
        Err(open_security::SecurityError::MasterKeyMissing { .. }) => {
            match generate_master_key_file(&key_file) {
                Ok(ring) => {
                    println!(
                        "Generated 0600 master key file at: {} (keep this file backed up securely outside the database)",
                        key_file.display()
                    );
                    ring
                }
                Err(err) => {
                    eprintln!("error: failed to create master key file: {err}");
                    db.close().await;
                    return ExitCode::FAILURE;
                }
            }
        }
        Err(err) => {
            eprintln!("error: failed to load master key: {err}");
            db.close().await;
            return ExitCode::FAILURE;
        }
    };

    let setup_req = SetupRequest {
        username: args.username,
        email: args.email,
        workspace_name: args.workspace_name,
        project_name: args.project_name,
    };

    match IdentityService::bootstrap_setup(&db, &keyring, setup_req, &password).await {
        Ok(res) => {
            println!("OPEN setup completed successfully:");
            println!("  Mode:              {}", config.mode);
            println!("  Data directory:    {}", config.storage.data_dir.display());
            println!(
                "  Database:          {}",
                config.storage.resolved_database_path().display()
            );
            println!("  Master key ID:     {}", res.active_key_id);
            println!(
                "  Admin user:        {} ({})",
                res.admin_username, res.admin_user_id
            );
            println!(
                "  Default workspace: {} ({})",
                res.workspace.slug, res.workspace.id
            );
            println!(
                "  Default project:   {} ({})",
                res.project.slug, res.project.id
            );
            db.close().await;
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: setup failed: {err}");
            db.close().await;
            ExitCode::FAILURE
        }
    }
}

fn read_setup_password(from_stdin: bool) -> Result<String, String> {
    if from_stdin {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|err| format!("failed to read password from stdin: {err}"))?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_owned();
        if trimmed.is_empty() {
            return Err("password from stdin cannot be empty".to_owned());
        }
        return Ok(trimmed);
    }

    let first = rpassword::prompt_password("Admin password (min 12 chars): ")
        .map_err(|err| format!("failed to read password interactively: {err}"))?;
    let second = rpassword::prompt_password("Confirm admin password: ")
        .map_err(|err| format!("failed to read password confirmation: {err}"))?;
    if first != second {
        return Err("passwords do not match".to_owned());
    }
    Ok(first)
}

async fn run_serve(config_path: Option<&Path>, overrides: ConfigOverrides) -> ExitCode {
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

    // Enforce Server Mode security prerequisites (PRD Sections 7.1, 7.6, 14).
    let env_key = SystemEnv.get("OPEN_MASTER_KEY");
    let key_file = config
        .security
        .resolved_master_key_file(&config.storage.data_dir);
    let loaded_keyring = match KeyRing::load(env_key.as_deref(), &key_file) {
        Ok(ring) => {
            if let Err(err) = IdentityService::verify_master_key_canary(&db, &ring).await {
                error!(error = %err, "Master key failed canary verification against stored secrets");
                eprintln!(
                    "error: configured master key cannot decrypt stored verification canary: {err}"
                );
                db.close().await;
                return ExitCode::FAILURE;
            }
            info!(active_key_id = %ring.active_key_id(), "Master key loaded and canary verified");
            Some(Arc::new(ring))
        }
        Err(err) if config.mode == AppMode::Server => {
            error!(error = %err, "Master key is required in Server Mode");
            eprintln!("error: Server Mode requires a valid master key: {err}");
            db.close().await;
            return ExitCode::FAILURE;
        }
        Err(err) => {
            warn!(
                error = %err,
                "Master key not configured yet in Local Mode; run `open-gw setup` to initialize credentials"
            );
            None
        }
    };

    let registry = Arc::new(ProviderRegistry::built_in_catalog());
    if let Err(err) = ProviderConnectionService::sync_catalog(&db, &registry).await {
        error!(error = %err, "Failed to sync built-in provider catalog");
        eprintln!("error: failed to synchronize provider catalog: {err}");
        db.close().await;
        return ExitCode::FAILURE;
    }

    match db.count_admins().await {
        Ok(0) if config.mode == AppMode::Server => {
            error!("Server Mode requires at least one administrator account");
            eprintln!(
                "error: Server Mode cannot start without an administrator account; run `open-gw setup` first"
            );
            db.close().await;
            return ExitCode::FAILURE;
        }
        Ok(0) => {
            warn!("No administrator account configured yet; run `open-gw setup` to create one");
        }
        Ok(_) => {}
        Err(err) => {
            error!(error = %err, "Failed to verify administrator accounts");
            db.close().await;
            return ExitCode::FAILURE;
        }
    }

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

    let state = AppState::with_provider_engine(db, &config, registry, loaded_keyring);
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

async fn run_keys(config_path: Option<&Path>, args: KeysArgs) -> ExitCode {
    let overrides = ConfigOverrides {
        data_dir: args.data_dir,
        ..ConfigOverrides::default()
    };
    let loaded = match ConfigLoader::load(config_path, &SystemEnv, overrides) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("error: configuration failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let config = loaded.config;

    let db = match Database::connect_and_migrate(&config.storage).await {
        Ok(db) => db,
        Err(err) => {
            eprintln!("error: storage initialization failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let code = match args.command {
        KeysCommand::Create {
            project,
            name,
            scopes,
            expires_days,
        } => {
            let Some(workspace) = (match db.find_default_workspace().await {
                Ok(ws) => ws,
                Err(err) => {
                    eprintln!("error: failed to query default workspace: {err}");
                    db.close().await;
                    return ExitCode::FAILURE;
                }
            }) else {
                eprintln!("error: OPEN is not initialized yet; run `open-gw setup` first");
                db.close().await;
                return ExitCode::FAILURE;
            };

            match AuthService::create_api_key(
                &db,
                &workspace.id,
                &project,
                None,
                &name,
                &scopes,
                expires_days,
                None,
                None,
            )
            .await
            {
                Ok(created) => {
                    println!(
                        "API key created (save this secret now — it will NOT be shown again):"
                    );
                    println!("  Key ID:    {}", created.record.id);
                    println!("  Lookup ID: {}", created.record.lookup_id);
                    println!("  Project:   {}", created.record.project_id);
                    println!("  Scopes:    {}", created.record.scopes_json);
                    println!("  API Key:   {}", created.plaintext_key.expose_secret());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: failed to create API key: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        KeysCommand::List { project } => {
            let Some(workspace) = (match db.find_default_workspace().await {
                Ok(ws) => ws,
                Err(err) => {
                    eprintln!("error: failed to query default workspace: {err}");
                    db.close().await;
                    return ExitCode::FAILURE;
                }
            }) else {
                eprintln!("error: OPEN is not initialized yet; run `open-gw setup` first");
                db.close().await;
                return ExitCode::FAILURE;
            };

            let proj = match IdentityService::get_project(&db, &workspace.id, &project).await {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("error: {err}");
                    db.close().await;
                    return ExitCode::FAILURE;
                }
            };

            match db.list_api_keys_in_project(&workspace.id, &proj.id).await {
                Ok(keys) => {
                    if keys.is_empty() {
                        println!("No API keys found for project '{}'.", proj.slug);
                    } else {
                        for k in keys {
                            let status = if k.revoked_at.is_some() {
                                "revoked"
                            } else {
                                "active"
                            };
                            println!(
                                "{}  lookup={}  name=\"{}\"  status={}  created={}",
                                k.id, k.lookup_id, k.name, status, k.created_at
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: failed to list API keys: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        KeysCommand::Revoke { key_id, yes } => {
            if !yes && !confirm_destructive(&format!("Revoke API key '{key_id}'?")) {
                println!("Cancelled.");
                db.close().await;
                return ExitCode::FAILURE;
            }
            let Some(workspace) = (match db.find_default_workspace().await {
                Ok(ws) => ws,
                Err(err) => {
                    eprintln!("error: failed to query default workspace: {err}");
                    db.close().await;
                    return ExitCode::FAILURE;
                }
            }) else {
                eprintln!("error: OPEN is not initialized yet; run `open-gw setup` first");
                db.close().await;
                return ExitCode::FAILURE;
            };

            match db.revoke_api_key_in_workspace(&workspace.id, &key_id).await {
                Ok(true) => {
                    println!("Revoked API key '{key_id}'.");
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    eprintln!("error: active API key '{key_id}' not found");
                    ExitCode::FAILURE
                }
                Err(err) => {
                    eprintln!("error: failed to revoke API key: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        KeysCommand::RotateMaster { new_key_id, yes } => {
            if !yes
                && !confirm_destructive(
                    "Rotate master encryption key and re-encrypt all stored secrets?",
                )
            {
                println!("Cancelled.");
                db.close().await;
                return ExitCode::FAILURE;
            }

            let env_key = SystemEnv.get("OPEN_MASTER_KEY");
            let key_file = config
                .security
                .resolved_master_key_file(&config.storage.data_dir);
            let current_ring = match KeyRing::load(env_key.as_deref(), &key_file) {
                Ok(ring) => ring,
                Err(err) => {
                    eprintln!("error: failed to load current master key: {err}");
                    db.close().await;
                    return ExitCode::FAILURE;
                }
            };

            if *current_ring.source() == MasterKeySource::Env {
                eprintln!(
                    "error: OPEN_MASTER_KEY is managed via environment variable; unset it or rotate via key file at '{}'",
                    key_file.display()
                );
                db.close().await;
                return ExitCode::FAILURE;
            }

            let next_id =
                new_key_id.unwrap_or_else(|| next_key_version(current_ring.active_key_id()));
            let new_key = match MasterKey::generate(next_id) {
                Ok(k) => k,
                Err(err) => {
                    eprintln!("error: failed to generate new master key: {err}");
                    db.close().await;
                    return ExitCode::FAILURE;
                }
            };

            match IdentityService::rotate_master_key(&db, &current_ring, new_key).await {
                Ok((next_ring, result)) => {
                    if let Err(err) = write_key_ring_file(&key_file, &next_ring, true) {
                        eprintln!(
                            "error: secrets re-encrypted in DB, but failed to persist updated key file '{}': {err}",
                            key_file.display()
                        );
                        db.close().await;
                        return ExitCode::FAILURE;
                    }
                    println!(
                        "Master key rotated successfully: {} -> {} ({} secret record(s) re-encrypted).",
                        result.previous_key_id, result.new_key_id, result.rotated_records
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: master key rotation failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    };

    db.close().await;
    code
}

fn confirm_destructive(prompt: &str) -> bool {
    print!("{prompt} [y/N]: ");
    let _ = io::stdout().flush();
    let mut input = String::new();
    if io::stdin().lock().read_line(&mut input).is_err() {
        return false;
    }
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn next_key_version(current: &str) -> String {
    if let Some(num) = current
        .strip_prefix('v')
        .and_then(|rest| rest.parse::<u64>().ok())
    {
        return format!("v{}", num.saturating_add(1));
    }
    format!("v{}", uuid::Uuid::new_v4().simple())
}

async fn run_providers(config_path: Option<&Path>, args: ProvidersArgs) -> ExitCode {
    let overrides = ConfigOverrides {
        data_dir: args.data_dir,
        ..ConfigOverrides::default()
    };
    let loaded = match ConfigLoader::load(config_path, &SystemEnv, overrides) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("error: configuration failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let config = loaded.config;
    let registry = ProviderRegistry::built_in_catalog();

    match args.command {
        ProvidersCommand::List => {
            let db_opt = Database::connect_and_migrate(&config.storage).await.ok();
            let connections = if let Some(ref db) = db_opt {
                if let Ok(Some(ws)) = db.find_default_workspace().await {
                    db.list_provider_connections_in_workspace(&ws.id)
                        .await
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            println!("Built-in Provider Catalog:");
            for manifest in registry.list_catalog() {
                let conn_status = if !manifest.is_connectable() {
                    "unsupported"
                } else {
                    connections
                        .iter()
                        .find(|c| c.provider_id == manifest.id)
                        .map_or("not_connected", |c| c.status.as_str())
                };
                println!(
                    "  {:<15} integration={:<10} runtime={:<8} connection={}",
                    manifest.id,
                    manifest.integration_status.as_str(),
                    manifest.runtime_status.as_str(),
                    conn_status
                );
            }
            if let Some(db) = db_opt {
                db.close().await;
            }
            ExitCode::SUCCESS
        }
        ProvidersCommand::Test { provider_id } => {
            let db = match Database::connect_and_migrate(&config.storage).await {
                Ok(db) => db,
                Err(err) => {
                    eprintln!("error: storage initialization failed: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let Some(workspace) = (match db.find_default_workspace().await {
                Ok(ws) => ws,
                Err(err) => {
                    eprintln!("error: failed to load default workspace: {err}");
                    db.close().await;
                    return ExitCode::FAILURE;
                }
            }) else {
                eprintln!("error: OPEN is not initialized yet; run `open-gw setup` first");
                db.close().await;
                return ExitCode::FAILURE;
            };

            let env_key = SystemEnv.get("OPEN_MASTER_KEY");
            let key_file = config
                .security
                .resolved_master_key_file(&config.storage.data_dir);
            let keyring = match KeyRing::load(env_key.as_deref(), &key_file) {
                Ok(ring) => ring,
                Err(err) => {
                    eprintln!("error: failed to load master key: {err}");
                    db.close().await;
                    return ExitCode::FAILURE;
                }
            };

            let code = match ProviderConnectionService::test_connection(
                &db,
                &registry,
                &keyring,
                &workspace.id,
                &provider_id,
            )
            .await
            {
                Ok(res) => {
                    println!(
                        "Provider '{}' connection test OK ({}ms): {}",
                        provider_id, res.latency_ms, res.detail
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: provider test failed: {err}");
                    ExitCode::FAILURE
                }
            };
            db.close().await;
            code
        }
    }
}

async fn run_models(config_path: Option<&Path>, args: ModelsArgs) -> ExitCode {
    let overrides = ConfigOverrides {
        data_dir: args.data_dir,
        ..ConfigOverrides::default()
    };
    let loaded = match ConfigLoader::load(config_path, &SystemEnv, overrides) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("error: configuration failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let config = loaded.config;

    match args.command {
        ModelsCommand::List { provider } => {
            let db = match Database::connect_and_migrate(&config.storage).await {
                Ok(db) => db,
                Err(err) => {
                    eprintln!("error: storage initialization failed: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let Some(workspace) = (match db.find_default_workspace().await {
                Ok(ws) => ws,
                Err(err) => {
                    eprintln!("error: failed to load default workspace: {err}");
                    db.close().await;
                    return ExitCode::FAILURE;
                }
            }) else {
                eprintln!("error: OPEN is not initialized yet; run `open-gw setup` first");
                db.close().await;
                return ExitCode::FAILURE;
            };

            let code = match db
                .list_provider_models_in_workspace(&workspace.id, provider.as_deref())
                .await
            {
                Ok(models) => {
                    if models.is_empty() {
                        println!("No discovered models found for default workspace.");
                    } else {
                        for m in models {
                            println!(
                                "{}/{}  enabled={}  available={}  ctx={:?}",
                                m.provider_id,
                                m.model_id,
                                m.is_enabled,
                                m.is_available,
                                m.context_window
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: failed to list models: {err}");
                    ExitCode::FAILURE
                }
            };
            db.close().await;
            code
        }
    }
}
