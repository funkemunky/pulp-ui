use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::auth::LiveSecurityConfig;
use crate::config::Config;
use crate::pulp::client::PulpClient;
/// Periodically refresh shared Pulp metadata and recently used repository snapshots.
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
        let ttl = Duration::from_secs(self.config.public_catalog_cache_ttl_secs);
        let interval = Duration::from_secs(interval_secs);
        let tick = if ttl.is_zero() {
            interval
        } else {
            interval.min(ttl / 4)
        };
        let refresh_age = if ttl.is_zero() {
            tick
        } else {
            interval.min(ttl / 2)
        };
        let mut ticker = tokio::time::interval(tick);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            self.warm_all(refresh_age).await;
        }
    }

    /// Refresh all caches: plugins (which cascades to status), public catalog, and enriched repos.
    async fn warm_all(&self, refresh_age: Duration) {
        tracing::debug!("Cache warmer: starting refresh cycle");

        let started = Instant::now();

        // Warm the plugin cache (triggers status refresh as a side effect).
        let auth = self.pulp.anonymous_browse_auth();
        let plugins_before = Instant::now();
        let _plugins = self.pulp.plugins(&auth).await;
        let _status = self.pulp.get_status_cached(&auth).await;
        let plugin_ms = plugins_before.elapsed().as_millis();

        // Warm the public catalog (if anonymous browse is enabled).
        let catalog_ms = if self.config.public_catalog_cache_ttl_secs > 0
            && self.security.current().auth_allow_anonymous_browse {
            let docker_host = self.config.docker_registry_host();
            let started_cat = Instant::now();
            let _catalog = self
                .pulp
                .refresh_public_repositories(&self.config.public_url, &docker_host, refresh_age)
                .await;
            started_cat.elapsed().as_millis()
        } else {
            0
        };

        // Warm the enriched repository cache for authenticated users.
        let started_enriched = Instant::now();
        self.pulp.warm_enriched_repos(refresh_age).await;
        let enriched_ms = started_enriched.elapsed().as_millis();

        let total_ms = started.elapsed().as_millis();
        tracing::debug!(
            total_ms,
            plugin_ms,
            catalog_ms,
            enriched_ms,
            "Cache warmer: refresh cycle complete"
        );
    }
}
