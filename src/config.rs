use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use rand::RngCore;
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PulpAuthMode {
    /// OIDC & API key requests use REMOTE_USER header; Basic login sessions forward Basic credentials.
    Hybrid,
    /// Always authenticate upstream to Pulp using the configured REMOTE_USER header.
    RemoteUser,
    /// Always authenticate upstream to Pulp using HTTP Basic Auth (falling back to service account if configured).
    Basic,
    /// Always authenticate upstream to Pulp using the configured service account (optionally also sending REMOTE_USER).
    ServiceAccount,
}

impl PulpAuthMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hybrid" | "" => Ok(Self::Hybrid),
            "remote_user" | "remote-user" | "remoteuser" => Ok(Self::RemoteUser),
            "basic" | "basic_passthrough" | "basic-passthrough" => Ok(Self::Basic),
            "service_account" | "service-account" | "serviceaccount" => Ok(Self::ServiceAccount),
            other => anyhow::bail!(
                "Invalid PULP_AUTH_MODE '{other}'. Expected one of: hybrid, remote_user, basic, service_account"
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hybrid => "hybrid",
            Self::RemoteUser => "remote_user",
            Self::Basic => "basic",
            Self::ServiceAccount => "service_account",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DockerTokenMode {
    /// Forward token requests to Pulp's `/token/` endpoint under the resolved Pulp identity.
    ProxyPulp,
    /// Sign Docker Registry V2 JWT tokens locally using DOCKER_TOKEN_PRIVATE_KEY_PATH.
    LocalSign,
}

impl DockerTokenMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "proxy_pulp" | "proxy-pulp" | "pulp" | "" => Ok(Self::ProxyPulp),
            "local_sign" | "local-sign" | "local" => Ok(Self::LocalSign),
            other => anyhow::bail!(
                "Invalid DOCKER_TOKEN_MODE '{other}'. Expected one of: proxy_pulp, local_sign"
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProxyPulp => "proxy_pulp",
            Self::LocalSign => "local_sign",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    Pretty,
    Json,
}

#[derive(Clone)]
pub struct Config {
    // Server
    pub bind_addr: SocketAddr,
    pub public_url: String,
    pub log_format: LogFormat,
    pub max_upload_mb: usize,
    pub chunk_upload_threshold_mb: usize,
    pub chunk_size_mb: usize,

    // Database
    pub database_url: String,

    // Pulp upstream
    pub pulp_url: String,
    pub pulp_insecure_tls: bool,
    pub pulp_auth_mode: PulpAuthMode,
    pub pulp_remote_user_header: String,
    pub pulp_proxy_shared_secret_header: Option<String>,
    pub pulp_proxy_shared_secret: Option<String>,
    pub pulp_admin_username: Option<String>,
    pub pulp_admin_password: Option<String>,
    pub pulp_default_domain: String,
    pub pulp_domains_enabled: Option<bool>,
    pub public_catalog_cache_ttl_secs: u64,
    pub cache_warm_interval_secs: u64,
    pub cache_warm_enabled: bool,
    pub sync_scheduler_enabled: bool,
    pub sync_scheduler_tick_secs: u64,

    // Sessions & auth
    pub session_secret: String,
    pub session_secret_generated: bool,
    pub session_ttl_hours: i64,
    pub cookie_secure: bool,
    pub auth_enable_basic_login: bool,
    pub auth_trust_proxy_headers: bool,
    pub auth_trust_proxy_user_header: String,
    pub auth_trust_proxy_email_header: String,
    pub auth_trust_proxy_groups_header: String,
    pub auth_trust_proxy_secret_header: Option<String>,
    pub auth_trust_proxy_secret: Option<String>,
    pub auth_proxy_logout_url: Option<String>,
    pub auth_allow_anonymous_browse: bool,

    // OIDC
    pub oidc_enabled: bool,
    pub oidc_issuer_url: Option<String>,
    pub oidc_client_id: Option<String>,
    pub oidc_client_secret: Option<String>,
    pub oidc_redirect_url: String,
    pub oidc_scopes: Vec<String>,
    pub oidc_username_claim: String,
    pub oidc_groups_claim: String,
    pub oidc_admin_groups: Vec<String>,
    pub oidc_auto_provision_user: bool,
    pub oidc_button_label: String,

    // Docker Registry V2 Gateway
    pub docker_gateway_enabled: bool,
    pub docker_service_name: String,
    pub docker_token_mode: DockerTokenMode,
    pub docker_token_private_key_path: Option<PathBuf>,
    pub docker_token_issuer: String,
    pub docker_token_ttl_seconds: u64,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("bind_addr", &self.bind_addr)
            .field("public_url", &self.public_url)
            .field("log_format", &self.log_format)
            .field("max_upload_mb", &self.max_upload_mb)
            .field("chunk_upload_threshold_mb", &self.chunk_upload_threshold_mb)
            .field("chunk_size_mb", &self.chunk_size_mb)
            .field("database_url", &redact_db_url(&self.database_url))
            .field("pulp_url", &self.pulp_url)
            .field("pulp_insecure_tls", &self.pulp_insecure_tls)
            .field("pulp_auth_mode", &self.pulp_auth_mode)
            .field("pulp_remote_user_header", &self.pulp_remote_user_header)
            .field(
                "pulp_proxy_shared_secret",
                &self.pulp_proxy_shared_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("pulp_admin_username", &self.pulp_admin_username)
            .field(
                "pulp_admin_password",
                &self.pulp_admin_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("pulp_default_domain", &self.pulp_default_domain)
            .field(
                "public_catalog_cache_ttl_secs",
                &self.public_catalog_cache_ttl_secs,
            )
            .field("cache_warm_interval_secs", &self.cache_warm_interval_secs)
            .field("cache_warm_enabled", &self.cache_warm_enabled)
            .field("sync_scheduler_enabled", &self.sync_scheduler_enabled)
            .field("sync_scheduler_tick_secs", &self.sync_scheduler_tick_secs)
            .field("session_secret", &"[REDACTED]")
            .field("session_ttl_hours", &self.session_ttl_hours)
            .field("cookie_secure", &self.cookie_secure)
            .field("auth_enable_basic_login", &self.auth_enable_basic_login)
            .field("auth_trust_proxy_headers", &self.auth_trust_proxy_headers)
            .field(
                "auth_trust_proxy_user_header",
                &self.auth_trust_proxy_user_header,
            )
            .field(
                "auth_trust_proxy_email_header",
                &self.auth_trust_proxy_email_header,
            )
            .field(
                "auth_trust_proxy_groups_header",
                &self.auth_trust_proxy_groups_header,
            )
            .field(
                "auth_trust_proxy_secret_header",
                &self.auth_trust_proxy_secret_header,
            )
            .field(
                "auth_trust_proxy_secret",
                &self.auth_trust_proxy_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("auth_proxy_logout_url", &self.auth_proxy_logout_url)
            .field(
                "auth_allow_anonymous_browse",
                &self.auth_allow_anonymous_browse,
            )
            .field("oidc_enabled", &self.oidc_enabled)
            .field("oidc_issuer_url", &self.oidc_issuer_url)
            .field("oidc_client_id", &self.oidc_client_id)
            .field(
                "oidc_client_secret",
                &self.oidc_client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("oidc_redirect_url", &self.oidc_redirect_url)
            .field("oidc_scopes", &self.oidc_scopes)
            .field("oidc_username_claim", &self.oidc_username_claim)
            .field("oidc_groups_claim", &self.oidc_groups_claim)
            .field("oidc_admin_groups", &self.oidc_admin_groups)
            .field("oidc_auto_provision_user", &self.oidc_auto_provision_user)
            .field("docker_gateway_enabled", &self.docker_gateway_enabled)
            .field("docker_service_name", &self.docker_service_name)
            .field("docker_token_mode", &self.docker_token_mode)
            .field("docker_token_issuer", &self.docker_token_issuer)
            .field("docker_token_ttl_seconds", &self.docker_token_ttl_seconds)
            .finish()
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let bind_addr_str = env_or("BIND_ADDR", "0.0.0.0:8080");
        let bind_addr: SocketAddr = bind_addr_str
            .parse()
            .with_context(|| format!("Invalid BIND_ADDR '{bind_addr_str}'"))?;

        let public_url = env_or("PUBLIC_URL", "http://localhost:8080")
            .trim_end_matches('/')
            .to_string();
        let parsed_public =
            Url::parse(&public_url).with_context(|| format!("Invalid PUBLIC_URL '{public_url}'"))?;

        let log_format = match env_or("LOG_FORMAT", "pretty").to_ascii_lowercase().as_str() {
            "json" => LogFormat::Json,
            _ => LogFormat::Pretty,
        };

        let max_upload_mb = env_parse("MAX_UPLOAD_MB", 2048usize)?;
        let chunk_upload_threshold_mb = env_parse("CHUNK_UPLOAD_THRESHOLD_MB", 16usize)?;
        let chunk_size_mb = env_parse("CHUNK_SIZE_MB", 8usize)?.max(1);

        let database_url = env_or("DATABASE_URL", "sqlite://./pulp-ui.db?mode=rwc");

        let pulp_url = env_or("PULP_URL", "http://localhost:8081")
            .trim_end_matches('/')
            .to_string();
        Url::parse(&pulp_url).with_context(|| format!("Invalid PULP_URL '{pulp_url}'"))?;

        let pulp_insecure_tls = env_bool("PULP_INSECURE_TLS", false);
        let pulp_auth_mode = PulpAuthMode::parse(&env_or("PULP_AUTH_MODE", "hybrid"))?;
        let pulp_remote_user_header = env_or("PULP_REMOTE_USER_HEADER", "X-Remote-User");
        let pulp_proxy_shared_secret_header = env_opt("PULP_PROXY_SHARED_SECRET_HEADER");
        let pulp_proxy_shared_secret = env_opt("PULP_PROXY_SHARED_SECRET");
        let pulp_admin_username = env_opt("PULP_ADMIN_USERNAME");
        let pulp_admin_password = env_opt("PULP_ADMIN_PASSWORD");
        let pulp_default_domain = env_or("PULP_DEFAULT_DOMAIN", "default");
        let pulp_domains_enabled = env_opt("PULP_DOMAINS_ENABLED").map(|v| parse_bool(&v));
        let public_catalog_cache_ttl_secs = env_parse("PULP_PUBLIC_CATALOG_CACHE_TTL_SECONDS", 30u64)?;
        let cache_warm_interval_secs = env_parse("PULP_CACHE_WARM_INTERVAL_SECONDS", 120u64)?;
        let cache_warm_enabled = env_bool("PULP_CACHE_WARM_ENABLED", true);
        let sync_scheduler_enabled = env_bool("SYNC_SCHEDULER_ENABLED", true);
        let sync_scheduler_tick_secs = env_parse("SYNC_SCHEDULER_TICK_SECONDS", 30u64)?;

        let (session_secret, session_secret_generated) = match env_opt("SESSION_SECRET") {
            Some(s) if s.len() >= 16 => (s, false),
            Some(_) => anyhow::bail!("SESSION_SECRET must be at least 16 characters long"),
            None => {
                let mut bytes = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut bytes);
                (hex::encode(bytes), true)
            }
        };

        let session_ttl_hours = env_parse("SESSION_TTL_HOURS", 24i64)?.max(1);
        let cookie_secure = env_bool("COOKIE_SECURE", parsed_public.scheme() == "https");
        let auth_enable_basic_login = env_bool("AUTH_ENABLE_BASIC_LOGIN", true);
        let auth_trust_proxy_headers = env_bool("AUTH_TRUST_PROXY_HEADERS", false);
        let auth_trust_proxy_user_header = env_or("AUTH_TRUST_PROXY_USER_HEADER", "Remote-User");
        let auth_trust_proxy_email_header =
            env_or("AUTH_TRUST_PROXY_EMAIL_HEADER", "X-Remote-Email");
        let auth_trust_proxy_groups_header =
            env_or("AUTH_TRUST_PROXY_GROUPS_HEADER", "X-Remote-Groups");
        let auth_trust_proxy_secret_header = env_opt("AUTH_TRUST_PROXY_SECRET_HEADER");
        let auth_trust_proxy_secret = env_opt("AUTH_TRUST_PROXY_SECRET");
        let auth_proxy_logout_url = env_opt("AUTH_PROXY_LOGOUT_URL");
        let auth_allow_anonymous_browse = env_bool("AUTH_ALLOW_ANONYMOUS_BROWSE", false);

        let oidc_enabled = env_bool("OIDC_ENABLED", false);
        let oidc_issuer_url = env_opt("OIDC_ISSUER_URL").map(|s| s.trim_end_matches('/').to_string());
        let oidc_client_id = env_opt("OIDC_CLIENT_ID");
        let oidc_client_secret = env_opt("OIDC_CLIENT_SECRET");
        let oidc_redirect_url = env_or(
            "OIDC_REDIRECT_URL",
            &format!("{public_url}/auth/oidc/callback"),
        );
        let oidc_scopes = env_or("OIDC_SCOPES", "openid profile email")
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let oidc_username_claim = env_or("OIDC_USERNAME_CLAIM", "preferred_username");
        let oidc_groups_claim = env_or("OIDC_GROUPS_CLAIM", "groups");
        let oidc_admin_groups = env_opt("OIDC_ADMIN_GROUPS")
            .map(|s| {
                s.split(',')
                    .map(|g| g.trim().to_string())
                    .filter(|g| !g.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let oidc_auto_provision_user = env_bool("OIDC_AUTO_PROVISION_USER", true);
        let oidc_button_label = env_or("OIDC_BUTTON_LABEL", "Sign in with OIDC / SSO");

        if oidc_enabled && (oidc_issuer_url.is_none() || oidc_client_id.is_none()) {
            anyhow::bail!(
                "OIDC_ENABLED=true requires OIDC_ISSUER_URL and OIDC_CLIENT_ID to be set"
            );
        }

        let docker_gateway_enabled = env_bool("DOCKER_GATEWAY_ENABLED", true);
        let default_docker_service = match (parsed_public.host_str(), parsed_public.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_string(),
            _ => "localhost:8080".to_string(),
        };
        let docker_service_name = env_or("DOCKER_SERVICE_NAME", &default_docker_service);
        let docker_token_mode = DockerTokenMode::parse(&env_or("DOCKER_TOKEN_MODE", "proxy_pulp"))?;
        let docker_token_private_key_path = env_opt("DOCKER_TOKEN_PRIVATE_KEY_PATH").map(PathBuf::from);
        let docker_token_issuer = env_or("DOCKER_TOKEN_ISSUER", "pulp-ui");
        let docker_token_ttl_seconds = env_parse("DOCKER_TOKEN_TTL_SECONDS", 900u64)?.max(60);

        Ok(Self {
            bind_addr,
            public_url,
            log_format,
            max_upload_mb,
            chunk_upload_threshold_mb,
            chunk_size_mb,
            database_url,
            pulp_url,
            pulp_insecure_tls,
            pulp_auth_mode,
            pulp_remote_user_header,
            pulp_proxy_shared_secret_header,
            pulp_proxy_shared_secret,
            pulp_admin_username,
            pulp_admin_password,
            pulp_default_domain,
            pulp_domains_enabled,
            public_catalog_cache_ttl_secs,
            cache_warm_interval_secs,
            cache_warm_enabled,
            sync_scheduler_enabled,
            sync_scheduler_tick_secs,
            session_secret,
            session_secret_generated,
            session_ttl_hours,
            cookie_secure,
            auth_enable_basic_login,
            auth_trust_proxy_headers,
            auth_trust_proxy_user_header,
            auth_trust_proxy_email_header,
            auth_trust_proxy_groups_header,
            auth_trust_proxy_secret_header,
            auth_trust_proxy_secret,
            auth_proxy_logout_url,
            auth_allow_anonymous_browse,
            oidc_enabled,
            oidc_issuer_url,
            oidc_client_id,
            oidc_client_secret,
            oidc_redirect_url,
            oidc_scopes,
            oidc_username_claim,
            oidc_groups_claim,
            oidc_admin_groups,
            oidc_auto_provision_user,
            oidc_button_label,
            docker_gateway_enabled,
            docker_service_name,
            docker_token_mode,
            docker_token_private_key_path,
            docker_token_issuer,
            docker_token_ttl_seconds,
        })
    }

    /// Host[:port] without scheme, suitable for `docker login <host>`.
    pub fn docker_registry_host(&self) -> String {
        if let Ok(parsed) = Url::parse(&self.public_url) {
            match (parsed.host_str(), parsed.port()) {
                (Some(h), Some(p)) => format!("{h}:{p}"),
                (Some(h), None) => h.to_string(),
                _ => self.docker_service_name.clone(),
            }
        } else {
            self.docker_service_name.clone()
        }
    }

    pub fn test_default(pulp_url: String, public_url: String) -> Self {
        let parsed = Url::parse(&public_url).unwrap_or_else(|_| Url::parse("http://localhost:8080").unwrap());
        let docker_service = match (parsed.host_str(), parsed.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => "localhost:8080".to_string(),
        };
        Self {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_url: public_url.trim_end_matches('/').to_string(),
            log_format: LogFormat::Pretty,
            max_upload_mb: 128,
            chunk_upload_threshold_mb: 1,
            chunk_size_mb: 1,
            database_url: "sqlite::memory:".to_string(),
            pulp_url: pulp_url.trim_end_matches('/').to_string(),
            pulp_insecure_tls: false,
            pulp_auth_mode: PulpAuthMode::Hybrid,
            pulp_remote_user_header: "X-Remote-User".to_string(),
            pulp_proxy_shared_secret_header: Some("X-Proxy-Secret".to_string()),
            pulp_proxy_shared_secret: Some("test-shared-secret".to_string()),
            pulp_admin_username: Some("admin".to_string()),
            pulp_admin_password: Some("admin-pass".to_string()),
            pulp_default_domain: "default".to_string(),
            pulp_domains_enabled: Some(false),
            public_catalog_cache_ttl_secs: 30,
            cache_warm_interval_secs: 120,
            cache_warm_enabled: false,
            sync_scheduler_enabled: false,
            sync_scheduler_tick_secs: 30,
            session_secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            session_secret_generated: false,
            session_ttl_hours: 24,
            cookie_secure: false,
            auth_enable_basic_login: true,
            auth_trust_proxy_headers: false,
            auth_trust_proxy_user_header: "Remote-User".to_string(),
            auth_trust_proxy_email_header: "X-Remote-Email".to_string(),
            auth_trust_proxy_groups_header: "X-Remote-Groups".to_string(),
            auth_trust_proxy_secret_header: None,
            auth_trust_proxy_secret: None,
            auth_proxy_logout_url: None,
            auth_allow_anonymous_browse: false,
            oidc_enabled: false,
            oidc_issuer_url: None,
            oidc_client_id: None,
            oidc_client_secret: None,
            oidc_redirect_url: format!("{}/auth/oidc/callback", public_url.trim_end_matches('/')),
            oidc_scopes: vec!["openid".into(), "profile".into(), "email".into()],
            oidc_username_claim: "preferred_username".to_string(),
            oidc_groups_claim: "groups".to_string(),
            oidc_admin_groups: vec!["pulp-admins".to_string()],
            oidc_auto_provision_user: true,
            oidc_button_label: "Sign in with OIDC / SSO".to_string(),
            docker_gateway_enabled: true,
            docker_service_name: docker_service,
            docker_token_mode: DockerTokenMode::ProxyPulp,
            docker_token_private_key_path: None,
            docker_token_issuer: "pulp-ui".to_string(),
            docker_token_ttl_seconds: 900,
        }
    }
}

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_or(name: &str, default: &str) -> String {
    env_opt(name).unwrap_or_else(|| default.to_string())
}

fn env_bool(name: &str, default: bool) -> bool {
    env_opt(name)
        .map(|v| parse_bool(&v))
        .unwrap_or(default)
}

fn parse_bool(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn env_parse<T>(name: &str, default: T) -> Result<T>
where
    T: std::str::FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    match env_opt(name) {
        Some(v) => v
            .parse::<T>()
            .with_context(|| format!("Invalid value '{v}' for {name}")),
        None => Ok(default),
    }
}

fn redact_db_url(url: &str) -> String {
    if let Ok(mut parsed) = Url::parse(url) {
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some("REDACTED"));
        }
        parsed.to_string()
    } else {
        url.to_string()
    }
}
