use reqwest::RequestBuilder;

use crate::auth::EffectiveSecuritySettings;
use crate::config::{Config, PulpAuthMode};

#[derive(Clone, Debug)]
pub enum UpstreamAuth {
    UserContext {
        username: String,
        basic_password: Option<String>,
    },
    ServiceAccount,
    Anonymous,
}

pub fn apply_upstream_auth(
    config: &Config,
    sec: &EffectiveSecuritySettings,
    mut req: RequestBuilder,
    auth: &UpstreamAuth,
) -> RequestBuilder {
    // Always attach shared secret header if configured (allows Pulp proxy to trust REMOTE_USER header).
    let attach_shared_secret = |mut r: RequestBuilder| -> RequestBuilder {
        if let (Some(header), Some(secret)) = (
            sec.pulp_proxy_shared_secret_header.as_deref(),
            sec.pulp_proxy_shared_secret.as_deref(),
        ) {
            if !header.is_empty() && !secret.is_empty() {
                r = r.header(header, secret);
            }
        }
        r
    };

    match auth {
        UpstreamAuth::Anonymous => req,
        UpstreamAuth::ServiceAccount => {
            if let (Some(user), Some(pass)) = (
                config.pulp_admin_username.as_deref(),
                config.pulp_admin_password.as_deref(),
            ) {
                req = req.basic_auth(user, Some(pass));
            }
            req
        }
        UpstreamAuth::UserContext {
            username,
            basic_password,
        } => match sec.pulp_auth_mode {
            PulpAuthMode::RemoteUser => {
                req = req.header(&sec.pulp_remote_user_header, username);
                attach_shared_secret(req)
            }
            PulpAuthMode::Basic => {
                if let Some(pw) = basic_password.as_deref() {
                    req.basic_auth(username, Some(pw))
                } else if let (Some(admin_u), Some(admin_p)) = (
                    config.pulp_admin_username.as_deref(),
                    config.pulp_admin_password.as_deref(),
                ) {
                    req.basic_auth(admin_u, Some(admin_p))
                } else {
                    req
                }
            }
            PulpAuthMode::ServiceAccount => {
                if let (Some(admin_u), Some(admin_p)) = (
                    config.pulp_admin_username.as_deref(),
                    config.pulp_admin_password.as_deref(),
                ) {
                    req = req.basic_auth(admin_u, Some(admin_p));
                }
                req = req.header(&sec.pulp_remote_user_header, username);
                attach_shared_secret(req)
            }
            PulpAuthMode::Hybrid => {
                if let Some(pw) = basic_password.as_deref() {
                    req.basic_auth(username, Some(pw))
                } else {
                    req = req.header(&sec.pulp_remote_user_header, username);
                    attach_shared_secret(req)
                }
            }
        },
    }
}
