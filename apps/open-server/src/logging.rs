use open_config::{LogFormat, LoggingConfig};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Initializes structured tracing output according to [`LoggingConfig`].
/// Respects `RUST_LOG` when set; otherwise defaults to the configured log level.
pub fn init_logging(config: &LoggingConfig) {
    let default_directive = format!(
        "open_server={level},open_storage={level},open_config={level},open_core={level},tower_http=info,sqlx=warn",
        level = config.level
    );

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_directive));

    let registry = tracing_subscriber::registry().with(env_filter);

    let result = match config.format {
        LogFormat::Pretty => registry.with(tracing_subscriber::fmt::layer()).try_init(),
        LogFormat::Json => registry
            .with(tracing_subscriber::fmt::layer().json())
            .try_init(),
    };

    if result.is_err() {
        // Subscriber already initialized (e.g. inside test harness).
    }
}
