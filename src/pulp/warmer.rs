use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::auth::LiveSecurityConfig;
use crate::config::Config;
use crate::pulp::client::PulpClient;
use crate::pulp::RepositorySummary;

/// Cached enriched repository snapshot for authenticated users.
/// Populated periodically by the cache warmer and by on-demand singleflight fetches.
#[derive(Clone)]
pub struct EnrichedRepoCache {
    pub repos: Vec<RepositorySummary>,
    pub public_url: String,
    pub docker_host: String,
    pub fetched_at: Instant,
}

/// Background cache warmer that periodically refreshes all Pulp caches
/// so page loads never wait on upstream API calls.
pub struct CacheWarmer {
    config: Arc<Config>,
    security: LiveSecurityConfig,
    pulp: PulpClient,
}

impl CacheWarmer {
    pub fn new(
        config: Arc<Config>,
        security: LiveSecurityConfig,
        pulp: PulpClient,
    ) -> Self {
        Self {
            config,
            security,
            pulp,
        }
    }

    /// Periodic background warm loop. Does an immediate warm, then repeats every interval.
    pub async fn run_periodic(self, interval_secs: u64) {
        let interval = Duration::from_secs(interval_secs);
        // Do an immediate warm on startup.
        self.warm_all().await;
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // skip first immediate tick
        loop {
            ticker.tick().await;
            self.warm_all().await;
        }
    }

    /// Refresh all caches: plugins (which cascades to status), public catalog, and enriched repos.
    async fn warm_all(&self) {
        tracing::debug!("Cache warmer: starting refresh cycle");

        let started = Instant::now();

        // Warm the plugin cache (triggers status refresh as a side effect).
        let auth = self.pulp.anonymous_browse_auth();
        let plugins_before = Instant::now();
        let _plugins = self.pulp.plugins(&auth).await;
        let plugin_ms = plugins_before.elapsed().as_millis();

        // Warm the public catalog (if anonymous browse is enabled).
        let catalog_ms = if self.security.current().auth_allow_anonymous_browse {
            let docker_host = self.config.docker_registry_host();
            let started_cat = Instant::now();
            let _catalog = self
                .pulp
                .list_public_repositories(None, None, &self.config.public_url, &docker_host)
                .await;
            started_cat.elapsed().as_millis()
        } else {
            0
        };

        // Warm the enriched repository cache for authenticated users.
        let enriched_ms = {
            let started_enr = Instant::now();
            let public_url = &self.config.public_url;
            let docker_host = self.config.docker_registry_host();
            let _ = self.pulp.cached_enriched_repos(public_url, &docker_host).await;
            started_enr.elapsed().as_millis()
        };

        let total_ms = started.elapsed().as_millis();
        tracing::info!(
            total_ms,
            plugin_ms,
            catalog_ms,
            enriched_ms,
            "Cache warmer: refresh cycle complete"
        );
    }
}
