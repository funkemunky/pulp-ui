use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use pulp_ui::config::{Config, LogFormat};
use pulp_ui::db::Store;
use pulp_ui::pulp::{CacheWarmer, SyncScheduler};
use pulp_ui::{build_router, AppState};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    // Support `--healthcheck` so minimal Docker images do not need curl/wget.
    if std::env::args().any(|a| a == "--healthcheck") {
        let code = run_healthcheck().await;
        std::process::exit(code);
    }

    // Install deterministic rustls crypto provider (avoids ambiguity with reqwest + sqlx + openidconnect).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    dotenvy::dotenv().ok();

    let config = Arc::new(Config::from_env()?);
    init_tracing(config.log_format);

    if config.session_secret_generated {
        tracing::warn!(
            "SESSION_SECRET was not set; generated an ephemeral secret. Set SESSION_SECRET in production for persistent sessions across restarts and replicas!"
        );
    }

    tracing::info!(
        bind_addr = %config.bind_addr,
        public_url = %config.public_url,
        pulp_url = %config.pulp_url,
        pulp_auth_mode = config.pulp_auth_mode.as_str(),
        oidc_enabled = config.oidc_enabled,
        docker_gateway_enabled = config.docker_gateway_enabled,
        "Starting pulp-ui server"
    );

    let store = Store::connect(&config.database_url).await?;
    let state = AppState::new(Arc::clone(&config), store.clone())?;
    state.load_runtime_settings().await?;

    // Non-fatal startup warmup for OIDC discovery.
    let oidc_warmup = state.oidc.clone();
    tokio::spawn(async move {
        oidc_warmup.warm_up().await;
    });

    // Periodically refresh Pulp metadata outside page requests.
    if config.cache_warm_enabled {
        let interval = config.cache_warm_interval_secs.max(15);
        let warmer = CacheWarmer::new(
            Arc::clone(&config),
            state.security.clone(),
            state.pulp.clone(),
        );
        tokio::spawn(async move {
            warmer.run_periodic(interval).await;
        });
    } else {
        // Non-fatal one-shot startup warmup (legacy fallback).
        let pulp_warmup = state.pulp.clone();
        let security_warmup = state.security.clone();
        let config_warmup = Arc::clone(&config);
        tokio::spawn(async move {
            let anon_auth = pulp_warmup.anonymous_browse_auth();
            let _ = pulp_warmup.plugins(&anon_auth).await;
            if security_warmup.current().auth_allow_anonymous_browse {
                let docker_host = config_warmup.docker_registry_host();
                let _ = pulp_warmup
                    .list_public_repositories(None, None, &config_warmup.public_url, &docker_host)
                    .await;
            }
        });
    }

    // Cron-scheduled repository syncs (safe with multiple replicas: runs are claimed in the DB).
    if config.sync_scheduler_enabled {
        let scheduler = SyncScheduler::new(store.clone(), state.pulp.clone());
        let tick = config.sync_scheduler_tick_secs;
        tokio::spawn(async move {
            scheduler.run_periodic(tick).await;
        });
    }

    // Periodic refresh of runtime security settings for multi-replica convergence.
    let sync_security = state.security.clone();
    let sync_store = store.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(e) = sync_security.refresh_from_store(&sync_store).await {
                tracing::warn!(error = %e, "Failed periodic runtime security settings sync");
            }
        }
    });

    // Periodic expired session & OIDC state cleanup.
    let cleanup_store = store.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(900));
        loop {
            interval.tick().await;
            match cleanup_store.purge_expired_sessions().await {
                Ok(n) if n > 0 => tracing::debug!(removed = n, "Purged expired sessions/states"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "Failed purging expired sessions"),
            }
        }
    });

    let app = build_router(state);
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .with_context(|| format!("Failed to bind to {}", config.bind_addr))?;

    tracing::info!("pulp-ui listening on http://{}", config.bind_addr);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("Server error")?;

    tracing::info!("pulp-ui shut down cleanly");
    Ok(())
}

fn init_tracing(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("pulp_ui=info,tower_http=info"));
    match format {
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .init();
        }
        LogFormat::Pretty => {
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
    }
}

async fn run_healthcheck() -> i32 {
    let port = std::env::var("BIND_ADDR")
        .ok()
        .and_then(|s| s.rsplit(':').next().map(ToString::to_string))
        .unwrap_or_else(|| "8080".to_string());
    let url = format!("http://127.0.0.1:{port}/healthz");
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(_) => return 1,
    };
    match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => 0,
        _ => 1,
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
