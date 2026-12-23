pub mod api_keys;
pub mod crypto;
pub mod oidc;
pub mod session;
pub mod settings;

pub use api_keys::{
    authenticate_api_key, check_docker_scopes, extract_prefix, generate_api_key, has_scope,
    looks_like_api_key, Scope,
};
pub use oidc::{OidcManager, OidcUserIdentity};
pub use session::{
    build_clear_named_cookie, build_clear_session_cookie, build_session_cookie,
    create_user_session, extract_bearer_token, extract_cookie_names_with_prefixes,
    extract_x_api_key, load_user_from_session, maybe_clear_stale_session_cookie,
    parse_basic_auth, resolve_api_caller, verify_csrf, AuthenticatedUser, OptionalWebUser,
    RequireApiAuth, RequireWebUser, SESSION_COOKIE_NAME,
};
pub use settings::{
    normalize_realm_order, validate_header_name, EffectiveSecuritySettings, LiveSecurityConfig,
    RealmInfo,
};
