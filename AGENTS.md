# AGENTS.md — Architectural Decisions & Progress

Guide for coding agents and contributors working on **pulp-ui**. Keep this file updated whenever a key architectural decision changes or a milestone is completed.

## Project Overview

`pulp-ui` is a 100% Rust web UI and authentication middleware for **Pulp 3** built with **Axum 0.8 + Askama 0.12 + HTMX 2.0.4**. It compiles into a single self-contained binary (`target/release/pulp-ui`, ~22 MB) with templates compiled at build time and static assets (`app.css`, `app.js`, vendored `htmx.min.js`) embedded via `rust-embed`.

Repository layout:
- `src/config.rs` — env-based configuration (`Config::from_env()`) with redacted `Debug` impl.
- `src/error.rs` — `AppError` mapping to JSON or HTML error responses.
- `src/db/` + `migrations/{sqlite,postgres}/` — dual-backend SQLx store (`sessions`, `oidc_auth_states`, `api_keys`, `audit_logs`).
- `src/auth/` — AES-256-GCM crypto, Argon2id-hashed API keys (`pui_...`), OIDC (PKCE S256 + state + nonce), cookie/Bearer/X-API-Key/Basic session extractors & CSRF verification.
- `src/pulp/` — upstream auth strategy, built-in + OpenAPI-discovered plugin registry, typed Pulp 3 client, and single/chunked artifact upload engine.
- `src/proxy/` — streaming Pulp REST API proxy, Docker Registry V2 + `/token/` gateway, and content/Cargo/PyPI proxy.
- `src/routes/` + `templates/` + `static/` — server-rendered UI, HTMX partials, JSON API key endpoints, health/readiness probes.
- `deploy/` — Pulp settings fragment, Keycloak dev realm, Kustomize K8s manifests, and Helm chart.
- `.gitea/workflows/docker-image.yaml` — Gitea Actions CI (clippy, tests, Docker build & push).
- `tests/integration_test.rs` — end-to-end integration tests with in-process mock Pulp 3 and RS256 mock OIDC servers.

---

## Key Architectural Decisions

1. **Server-rendered Rust UI (`Axum 0.8 + Askama + vendored HTMX`) over WASM SPA**
   - Avoids WASM toolchain/bundler complexity, keeps builds fast and the Docker image small, supports air-gapped deployments (zero CDN runtime dependencies), and enables native streaming uploads/downloads.

2. **Configurable upstream Pulp auth (`PulpAuthMode` in `src/pulp/auth_strategy.rs`)**
   - Modes: `hybrid` (default), `remote_user`, `basic`, `service_account`.
   - In `hybrid`: OIDC sessions and API keys authenticate upstream to Pulp with `PULP_REMOTE_USER_HEADER` (default `X-Remote-User`) plus optional `PULP_PROXY_SHARED_SECRET_HEADER`/`PULP_PROXY_SHARED_SECRET`; Basic-login browser sessions forward AES-256-GCM-encrypted Basic credentials from server-side session storage.
   - Optional `PULP_ADMIN_USERNAME`/`PULP_ADMIN_PASSWORD` is used for background/admin actions such as OIDC user auto-provisioning (`OIDC_AUTO_PROVISION_USER=true`).

3. **Explicit `Db` enum (`Db::Sqlite` | `Db::Postgres`) with runtime SQLx queries**
   - Separate `migrations/sqlite/0001_initial.sql` and `migrations/postgres/0001_initial.sql` directories avoid dialect drift (`?` vs `$1`, RFC3339 `TEXT` vs `TIMESTAMPTZ`, `INTEGER` vs `BOOLEAN`).
   - Runtime `sqlx::query` avoids requiring a live database or `.sqlx` offline cache during `cargo build` or Docker builds.
   - SQLite is default (single-container / K8s PVC with `Recreate` strategy and `replicaCount: 1`); PostgreSQL enables multi-replica K8s deployments with HPA.

4. **Security & credential invariants**
   - **API keys (`pui_<8alnum>_<secret>`)**: bound to a Pulp username, stored only as Argon2id hashes, supporting scopes (`api:read`, `api:write`, `docker:pull`, `docker:push`, `content:read`, `content:write`, `*`), expiration, revocation, and audit logging. Placeholder usernames (`_token`, `apikey`, `oauth2`, `pulp-token`, `token`, empty) are accepted when CLI tools pass an API key as HTTP Basic password.
   - **Sessions**: random session ID in `HttpOnly`, `SameSite=Lax`, configurable `Secure` cookie. Basic passwords stored only encrypted with AES-256-GCM derived from `SESSION_SECRET` via SHA-256 domain separation (`pulp-ui:session-enc:v1:`).
   - **OIDC**: Authorization Code + PKCE (S256), CSRF `state`, `nonce` verification; state stored in DB (`oidc_auth_states`) for multi-replica compatibility. OIDC HTTP client uses `Policy::none()` redirects to prevent SSRF.
   - **CSRF**: synchronizer token (`_csrf` hidden form field / `X-CSRF-Token` header set by `static/js/app.js` on HTMX requests), enforced on all cookie-authenticated mutating routes.
   - **Proxies**: strip incoming `X-Remote-User` / `Remote-User` headers from external callers so identity headers cannot be spoofed; reject path traversal (`..`, `\`, `%2e%2e`, NUL).

5. **Universal Pulp 3 plugin coverage (`src/pulp/plugins.rs`)**
   - Built-in catalog covers `container` (mirror & push), `deb` (APT), `rust` (Cargo), `maven` (POM/JAR with GAV helper), `rpm`, `python` (PyPI), `npm`, `file`, `ansible`, `gem`, and `ostree`.
   - Runtime discovery merges `/pulp/api/v3/status/` versions and `/pulp/api/v3/docs/api.json` OpenAPI paths so any additional Pulp plugin installed on the server automatically appears in the UI.

6. **Docker Registry V2 + Token Auth gateway (`src/proxy/docker.rs`)**
   - `GET /v2/` returns standard `401` with `Docker-Distribution-Api-Version: registry/2.0` and `WWW-Authenticate: Bearer realm="<PUBLIC_URL>/token/",service="<DOCKER_SERVICE_NAME>"`.
   - `/token/` (`GET` & `POST`) validates `pui_` API keys and Docker scopes (`pull`/`push`/`*`), then proxies to Pulp `/token/` (`proxy_pulp`, default) or signs ES256/RS256 JWTs locally (`local_sign`).
   - `/v2/{*path}` streams bodies with zero RAM buffering and rewrites both `WWW-Authenticate` `realm="..."` and `Location` header origins (critical for `202 Accepted` on `POST /v2/<repo>/blobs/uploads/`) from `PULP_URL` to `PUBLIC_URL`.

7. **Deployment & CI defaults**
   - Multi-stage `Dockerfile` (`rust:1-bookworm` -> `debian:bookworm-slim`), non-root user `10001:10001`, read-only-root-friendly (writable `/data` & `/tmp`), built-in `--healthcheck` flag so no `curl`/`wget` is needed.
   - `docker-compose.yml` wires Pulp 3 (`deploy/pulp/settings.py`) and optional Keycloak (`--profile oidc`, `deploy/keycloak/pulp-realm.json`).
   - Both Kustomize (`deploy/k8s/`) and Helm (`deploy/helm/pulp-ui/`) target `gitea.funkemunky.cc/funkemunky/pulp-ui` by default.
   - `.gitea/workflows/docker-image.yaml` runs `clippy` + `cargo test` inside the `rust:1-bookworm` container (installing `nodejs` if absent for JS actions), then builds native multi-arch images via a runner matrix (`ubuntu-latest` for `linux/amd64`, `ubuntu-arm64` for `linux/arm64`) without QEMU using host-networked Buildx (`driver-opts: network=host`), pushes each arch by digest with per-arch registry layer caching (`:buildcache-amd64` / `:buildcache-arm64`), and merges them into a multi-arch OCI manifest list via `docker buildx imagetools create`.

---

## Conventions & Pitfalls for Agents

- **Axum 0.8 route syntax**: always use `{param}` and `{*path}` (not `:param` or `*path`).
- **Askama 0.12**:
  - Uses manual `HtmlTemplate<T>` `IntoResponse` wrapper in `src/routes/mod.rs` (no `askama_axum`/`askama_web`).
  - Avoid comparing `&String` to `String` directly in templates; use `.as_str()` (e.g., `d.as_str() == nav.active_domain.as_str()`).
  - Avoid complex Rust closures inside templates.
- **`openidconnect` 4.x**:
  - Store `Arc<DiscoveredOidc>` inside `RwLock<Option<Arc<DiscoveredOidc>>>` and clone the `Arc` before `.await` calls so no `RwLockReadGuard` is held across awaits or borrows.
  - Scope `id_token_verifier` inside a short block and `.clone()` verified claims immediately.
  - Use `openidconnect::reqwest::ClientBuilder` (not top-level `reqwest`) so the client matches `openidconnect`'s re-exported `reqwest` version.
  - Uses custom `EndSessionMetadata: AdditionalProviderMetadata` for RP-initiated logout (`end_session_endpoint`).
- **`rustls` crypto provider**: call `rustls::crypto::ring::default_provider().install_default()` (with `#[allow(deprecated)]` until migrating to `aws-lc-rs`) at startup and in tests so `reqwest` + `sqlx` + `openidconnect` do not panic with ambiguous providers.
- **Pulp 3 plugin path quirks**:
  - `pulp_python`: `repositories/python/python/` & `remotes/python/python/`, but `publications/python/pypi/` & `distributions/python/pypi/`.
  - `pulp_deb`: `deb/apt` (and `deb/verbatim` for verbatim publications).
  - `pulp_rust`: `rust/rust` and `/pulp/api/v3/cargo/tokens/`.
  - `pulp_container`: both `container/container` and `container/container-push` repo flavors; no separate publications.
- **UI copy & visual conventions** (calm, plain-language UI; see `static/css/app.css` utilities):
  - Sentence case for headings, buttons, tabs, labels and `data-confirm-action`; no `+`/`→` decorations on buttons; one short subtitle sentence per page; never mention Nexus/Sonatype/"enterprise".
  - At most one `btn-primary` per page; other actions are `btn-secondary` / `btn-ghost` / links. Destructive actions are `btn-danger` with `data-confirm`.
  - Badges only for a repo's format (`badge badge-{color}`) and real states (`badge state-{state}`), never hard-coded status. No uppercase labels, no grids of 6+ stat cards, no cards nested in cards.
  - Raw JSON, Pulp hrefs, internal IDs and rarely used form fields go inside `<details class="disclosure">` (renders as a quiet inline toggle inside cards). No inline `style=""` except the tree's `--depth` custom property; use the utility classes (`row`, `row-between`, `stack`, `mt-*`, `mb-*`, `meta`, `list-item`, `form-actions`, `card-footer`, …).
  - Breadcrumbs only on detail pages, not on top-level sidebar pages. The sidebar is a single nav (no Browse/Administration mode); `Users & roles` and `Sign-in settings` are shown only to admins.
  - Static assets are served with a content-hash `ETag` + `Cache-Control: no-cache`, so CSS/JS changes reach browsers on the next page load.
- **Large uploads & streaming**: upload routes override `DefaultBodyLimit::max(max_upload_mb)` and proxy routes use `DefaultBodyLimit::disable()`. Kubernetes Ingress must keep `nginx.ingress.kubernetes.io/proxy-body-size: "0"` and `proxy-request-buffering: "off"`.
- **Git hygiene**: commit each completed milestone and push to `origin master`. Never commit `target/`, `*.db*`, `.env`, or `__pycache__/`.

---

## Progress & Milestones

### Completed (pushed to `origin/master`)
- **`1489cc8`** — `Initial commit` (`README.md`)
- **`6615d75`** — `feat: implement core Rust Pulp 3 middleware, OIDC/API-key auth, Docker V2 gateway, and web UI`
  - Core crate, dual SQLite/PostgreSQL migrations, crypto/API keys/OIDC/sessions, Pulp client & plugin discovery, chunked uploader, API/Docker V2/content proxies, all UI routes/templates/embedded static assets.
- **`ed986df`** — `feat(deploy): add Dockerfile, docker-compose dev stack, Kustomize manifests, Helm chart, and README`
  - Multi-stage `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `deploy/pulp/settings.py`, `deploy/keycloak/pulp-realm.json`, `deploy/k8s/*.yaml`, `deploy/helm/pulp-ui/*`, `README.md`.
- **`69af8f2`** — `test: add end-to-end integration tests for OIDC, API keys, Docker V2 gateway, and Pulp workflows`
  - In-process mock Pulp 3 & RS256 mock OIDC tests (`tests/integration_test.rs`), clippy cleanup, removed stray `.pyc`, updated `.gitignore`.
- **`04ba3fb`** — `ci: add Gitea Actions workflow to test and build/push Docker image`
  - `.gitea/workflows/docker-image.yaml`, updated K8s/Helm image defaults to `gitea.funkemunky.cc/funkemunky/pulp-ui`, documented CI variables/secrets in `README.md`.
- **`21a437f`** — `docs: add AGENTS.md tracking key architectural decisions and progress`
  - Added `AGENTS.md` documenting architectural decisions, conventions, pitfalls, and milestone history.
- **`68b4827`** — `ci: build multi-arch Docker images natively via ubuntu-latest and ubuntu-latest-arm matrix`
  - Replaced QEMU multi-arch emulation in `.gitea/workflows/docker-image.yaml` with native `ubuntu-latest` (`linux/amd64`) and `ubuntu-latest-arm` (`linux/arm64`) matrix builds pushing by digest, per-arch build caches, and a `merge` job running `docker buildx imagetools create`.
- **`f7f6d5f`** — `ci: run test job in rust:1-bookworm container`
  - Configured the `test` job in `.gitea/workflows/docker-image.yaml` to use `container.image: rust:1-bookworm` (matching `Dockerfile`), ensuring `nodejs` is installed for JS actions and running `rustup component add clippy`.
- **Latest CI update** — `ci: target ubuntu-arm64 GARM pool and use host-networked Buildx driver`
  - Updated the ARM64 matrix leg in `.gitea/workflows/docker-image.yaml` from `ubuntu-latest-arm` to `ubuntu-arm64` and added `driver-opts: network=host` to `docker/setup-buildx-action@v3` in `build`. Corresponding GARM fixes in `funkemunkycc-deployments` mount the isolated DinD Unix socket (`/var/run/dind/docker.sock`) into job containers as `/var/run/docker.sock`, size `k8s-arm64` `medium` flavor to `2500m`/`6Gi` requests so it fits 4-OCPU OCI Always Free ARM nodes, and add `ubuntu-latest-arm` as an alias tag in `scripts/configure-garm-gitea.sh`.
- **`77daeac` / `cba90d3` / `c844805`** — `feat(auth,ci): add trusted proxy SSO, same-origin OIDC redirects, and multi-arch Gitea CI + cluster deploy`
  - Added same-origin redirect policy (up to 3 hops) in `src/auth/oidc.rs` to support Nextcloud OIDC discovery (`301 -> /index.php/.well-known/openid-configuration`).
  - Added opt-in trusted reverse-proxy SSO middleware (`AUTH_TRUST_PROXY_HEADERS`) in `src/auth/session.rs`, `src/config.rs`, `src/routes/auth.rs`, and `src/lib.rs`, plus integration test `test_trusted_proxy_sso_headers`.
  - Updated `.gitea/workflows/docker-image.yaml` to target `ubuntu-latest-arm`, push per-arch tags (`:sha-<short>-{amd64,arm64}`) instead of fragile digest artifacts, add secret/var fallbacks (`REGISTRY_TOKEN || PACKAGE_SECRET || GITEA_TOKEN || GITHUB_TOKEN`), set `apt-get` timeouts/retries, and rotate concurrency group to `-v2`. Set user-level `REGISTRY_TOKEN` Actions secret on Gitea.
  - Fixed GARM runners in `funkemunkycc-deployments`: excluded `dawsons-mac-mini` and sized `k8s-arm64` `medium` to `1500m`/`4Gi` (`5b108b1`), set `dnsConfig: ndots: "2"` + trailing dot on `.svc.cluster.local:` for Alpine/musl runners (`f5da899`), and lowered DinD MTU from `1280` to `1200` to fit below Flannel-over-Tailscale `1230` pod MTU (`1ee5427`).
  - Gitea Actions run `2922` (`c844805`) succeeded on all 4 jobs and published multi-arch `gitea.funkemunky.cc/funkemunky/pulp-ui:latest` & `:sha-c844805` (`linux/amd64` + `linux/arm64`, digest `sha256:56286dddd5ac7b40022ab6eb11a2a31945ff677bd33f5e0da7ba2bc2e8e23500`).
  - Deployed `pulp-ui` into `funkemunky-pulp` via `funkemunkycc-deployments/charts/pulp/` (`2da45f3`, chart `0.2.0`), backed by CNPG `Database/pulp-ui` (`pulp_ui`), `gitea-registry` pull secret, and nginx routing on `pulp-web` (with `oidc_backend.py` guarded by `if "HTTP_X_REMOTE_GROUPS" in request.META:`).
- **Nexus 3 UI parity overhaul** — `feat(ui): redesign pulp-ui for Sonatype Nexus Repository 3 visual and functional parity`
  - Added hierarchical content tree builder (`src/pulp/tree.rs`) producing flattened sorted `TreeRow` items (Askama-safe, no template recursion) with Maven GAV path derivation, APT pool paths, Docker tag/manifest trees, and format badges.
  - Extended `src/pulp/types.rs` and `src/pulp/client.rs` with `storage_used_human()`, `list_repositories_enriched()` (joins distributions & publications; avoids raw internal `127.0.0.1` container `registry_path`), `list_repo_content_paged()`, `search_content()`, `update_repository()`, `get_artifact_by_href()`, and group membership APIs (`get_group`, `list_group_users`, `add_group_user`, `remove_group_user`).
  - Added new routes: `/browse`, `/browse/{plugin}/{flavor}/{id}`, `/browse/{plugin}/{flavor}/{id}/inspect` (HTMX Asset/Component Inspector with artifact checksum enrichment, container manifest resolution, copyable client snippets, download URL, and delete action; SSRF-safe `/pulp/` href validation), `/search`, `/search/inspect`, `POST /repositories/{plugin}/{flavor}/{id}/update`, and `/groups/{id}` member management.
  - Enhanced `/repositories/new` (optional one-step distribution creation), `/repositories/{plugin}/{flavor}/{id}?tab=settings` (inline PATCH settings form), `/artifacts/upload` (pre-selected `?plugin=&repo=`), `/artifacts` (storage used KPI & copyable checksums), and `/system?section=...` (focused Nexus admin sections).
  - Rebuilt `static/css/app.css` and `static/js/app.js` with the Nexus 3 `48px` dark top bar, Browse (cube) / Administration (gear) mode switcher, centered global quick-search (`/` shortcut), Light Nexus Classic default + Dark theme toggle (`localStorage`), collapsible sidebar groups, split-pane Tree Browser + sticky Inspector, Copy URL modal, and toast notifications (zero external CDN dependencies).
  - Added `unit_content_tree_builder` and `test_nexus_browse_tree_inspector_search_and_admin_features` in `tests/integration_test.rs`.
- **Nexus 3 Maven 2 Upload Flow** — `feat(maven): implement Sonatype Nexus 3 multi-asset Maven upload workflow`
  - Added `src/pulp/maven.rs` with dependency-free POM coordinate parser (`parse_pom_coordinates`, supporting `<parent>` inheritance, `<properties>` substitution, and ignoring `<dependencies>`), minimal Maven 4.0.0 POM XML generator (`generate_maven_pom_xml`), coordinate validation, compound extension inference, and canonical path/filename builders.
  - Added `upload_maven_component` in `src/pulp/upload.rs`: validates unique `(classifier, extension)` pairs, auto-extracts coordinates from uploaded POMs, generates minimal POMs when enabled and no POM asset is supplied, registers Maven content via `content/maven/artifact/upload/` (falling back to `content/maven/artifact/` on 404/405), and atomically attaches all assets in one `modify_repository` call.
  - Added `/artifacts/upload` Nexus-style repository picker, shared `templates/maven_upload_form_partial.html` (`+ Add another asset`, multi-file dropzone, live Maven path & POM XML previews, auto POM detection), "View it now" deep-link to `/browse/...?filter=...`, and `<classifier>`/`<type>` support in Maven dependency snippets.
  - Added `unit_maven_pom_parsing_and_generation` and `test_nexus_maven_multi_asset_upload_flow` in `tests/integration_test.rs`.
- **Realms & Auth Settings UI** — `feat(security): add live database-backed Realms & Auth configuration at /system?section=security`
  - Added `migrations/{sqlite,postgres}/0002_runtime_settings.sql` (`app_settings` table) and `AppSettingRecord` / `get_app_setting` / `upsert_app_setting` / `delete_app_setting` in `src/db/`.
  - Added `LiveSecurityConfig` and `EffectiveSecuritySettings` in `src/auth/settings.rs` layering DB overrides over `Config::from_env()` with AES-256-GCM encrypted secret persistence (`oidc_client_secret`, `pulp_proxy_shared_secret`, `auth_trust_proxy_secret`), 5s/10s multi-replica refresh, and OIDC discovery fingerprint invalidation.
  - Wired `LiveSecurityConfig` through `AppState`, `OidcManager` (including live `test_discovery`), `PulpClient`, `apply_upstream_auth`, `resolve_api_caller`, `trusted_proxy_auth_middleware`, Docker `/v2/` & `/token/` gateway, and login/dashboard/system routes.
  - Added admin-only `POST /system/security`, `POST /system/security/oidc/test`, and `POST /system/security/reset` handlers with lockout protection (requiring at least one interactive login realm), header validation, and audit logging, plus `templates/system_security_partial.html` and interactive realm reordering/toggling in `static/js/app.js`.
  - Added `test_security_realms_and_auth_settings_ui` in `tests/integration_test.rs`.
- **Auth & Logout UX / Multi-Replica Consistency Fixes** — `fix(auth): fix sign-out re-login loop, cold-replica OIDC logout, inline OIDC test, and multi-replica settings refresh`
  - Converted "Test OIDC Discovery" in `templates/system_security_partial.html` and `src/routes/system.rs` to an inline HTMX request (`#nx-oidc-test-result`) so testing OIDC discovery no longer reloads the page or discards unsaved form edits.
  - Replaced 5s-throttled `maybe_refresh` with unconditional `refresh_from_store` on `/system`, `/system/security*`, `/login*`, `/auth/oidc/*`, and `/logout` handlers so multi-replica pods immediately observe newly saved DB settings.
  - Fixed the sign-out silent re-login loop: normalized proxy logout URLs ending in `/sign_out` with empty or `/` `rd` to `rd=/login?logged_out=1`, proactively cleared `pulp_ui_session`, Pulp `sessionid`/`csrftoken`, and incoming `_pulp_oidc*`/`_oauth2_proxy*` cookies (when not delegating directly to `/oauth2/sign_out`), ensured `OidcManager::end_session_url` warms cold replicas via `ensure_discovered()`, cleared stale session cookies in `RequireWebUser`, and added signed-out notice + Reverse Proxy SSO button on `templates/login.html`.
  - Added `test_logout_clears_sessions_and_prevents_relogin_loop` in `tests/integration_test.rs`.
- **Anonymous Public Repository Catalog**
  - Added `AUTH_ALLOW_ANONYMOUS_BROWSE` (`Config`, `EffectiveSecuritySettings`, `StoredSecuritySettings`, and live checkbox toggle at `/system?section=security`).
  - Added `OptionalWebUser` and `maybe_clear_stale_session_cookie` in `src/auth/session.rs`.
  - Extended `src/pulp/types.rs` and `src/pulp/client.rs` (`DistributionSummary::is_public()`, `RepositorySummary::is_public`, `list_public_repositories`, `find_public_repository`, `verify_content_in_repo_version`) so only unguarded, non-private, non-hidden, non-pull-through distributed repositories are exposed anonymously.
  - Updated `/` (`src/routes/dashboard.rs`), `/browse`, `/browse/{plugin}/{flavor}/{id}`, and `/browse/{plugin}/{flavor}/{id}/inspect` (`src/routes/browse.rs`) to serve read-only public views (`templates/public_base.html`, `templates/public_index.html`, `templates/public_browse_repo.html`, read-only `templates/asset_inspector_partial.html`) with IDOR content membership checks while keeping all admin/search/upload/API/user routes behind `RequireWebUser`.
  - Added `test_anonymous_public_repositories_view_and_isolation` in `tests/integration_test.rs`.
- **Apple HIG, Google Material Design 3 & WCAG 2.2 AA UI/UX Audit & Remediation**
  - Upgraded Light & Dark CSS tokens in `static/css/app.css` to meet WCAG 2.2 AA contrast ratios (>= 4.5:1 text/buttons, >= 3.0:1 borders/focus rings) across all surfaces and badges, added `color-scheme`, `@media (prefers-contrast: more)`, `@media (prefers-reduced-motion: reduce)`, `@media (pointer: coarse)` 44px touch targets, relative `rem` typography with `tabular-nums`, explicit `:focus-visible` focus rings, skip-to-main-content link, and a responsive mobile navigation drawer (`<= 820px`).
  - Upgraded `static/js/app.js` with OS-theme + `aria-pressed` sync, focus-trapped accessible confirmation dialog (`#nx-confirm-modal` defaulting focus to Cancel), `#nx-url-modal` focus restoration, WAI-ARIA TreeView arrow/Home/End keyboard navigation, keyboard search rows & dropzones, `[data-copy-code]`, password reveal toggles, and HTMX loading/error feedback.
  - Remediated all templates (`templates/*.html`): semantic `<nav class="nx-breadcrumb">` landmarks, explicit `<label for="...">` associations, `aria-current="page"`, `aria-live="polite"`, `rel="noopener noreferrer"` on external links, `Copy` buttons on all CLI snippets, non-blocking `data-confirm` dialogs, and fixed CSRF enforcement on `POST /system/plugins/refresh` (`src/routes/system.rs` & `templates/system.html`).
  - Added `test_ui_accessibility_and_hig_compliance` in `tests/integration_test.rs`.
- **Performance, Singleflight Discovery & Public Catalog Caching**
  - Added `PULP_PUBLIC_CATALOG_CACHE_TTL_SECONDS` (`public_catalog_cache_ttl_secs`, default `30s`) in `src/config.rs`.
  - Added singleflight refresh locks and caches in `src/pulp/client.rs`: plugin cache (`15m` healthy / `5m` degraded when OpenAPI fails, skipping redundant `Anonymous` retries on non-401/403 responses such as HTTP `500`), status cache (`15s` via `get_status_cached`, keeping `get_status`/`/readyz` live), and public repository catalog cache with automatic mutation invalidation on `repositories/`, `distributions/`, and `publications/` writes/deletes.
  - Bounded-parallelized plugin list fan-outs (`list_all_repositories`, `list_all_distributions`, `list_all_publications`, `list_all_remotes`) with `buffer_unordered`, fetched `plugins()` once per `list_repositories_enriched`, and added `search_content_with_context` to avoid double-fetching repositories on `/search`.
  - Moved the static/API/health skip check ahead of `security.maybe_refresh()` in `trusted_proxy_auth_middleware`, parallelized independent upstream calls via `tokio::join!` in `build_nav_context`, `dashboard`, `repositories`, `resources`, and `system`, and added non-fatal startup warmup for plugins and the public catalog in `src/main.rs`.
  - Added `test_plugin_discovery_singleflight_and_public_catalog_cache` in `tests/integration_test.rs`.
- **Maven Pull-Through Sync Fix & OpenAPI Sync Capability Detection**
  - Marked `maven` (`repositories/maven/maven/`) `supports_sync: false` in `src/pulp/plugins.rs` (Pulp's `pulp_maven` plugin does not expose a `/sync/` endpoint and uses on-demand pull-through caching via `MavenDistribution.remote`) and taught `discover_plugins()` to derive `supports_sync` directly from Pulp's OpenAPI `{..._repository_href}sync/` paths.
  - Updated `src/routes/repositories.rs` and `templates/repository_detail.html` so non-syncable repositories render pull-through cache / remote configuration guidance instead of a broken `Trigger Sync Task` button, and guarded `POST /repositories/{plugin}/{flavor}/{id}/sync` (plus upstream 404 fallback) to redirect cleanly with an explanatory flash message instead of surfacing a raw 404 error.
  - Improved `extract_pulp_error` in `src/pulp/client.rs` to strip Django HTML error pages into clean plain text, and added `test_maven_sync_tab_pull_through_and_sync_guard` in `tests/integration_test.rs`.
- **Background Cache Warmer & Enriched Repository Caching**
  - Added `PULP_CACHE_WARM_ENABLED` (default `true`) and `PULP_CACHE_WARM_INTERVAL_SECONDS` (default `120s`) in `src/config.rs`.
  - Added `src/pulp/warmer.rs` to refresh plugin metadata, status, the public catalog, and recently used repository snapshots in the background. Repository refreshes start before the catalog TTL expires.
  - Authenticated dashboard, browse, search, and repository list pages reuse repository, distribution, and publication metadata scoped to the upstream identity and Pulp domain. Basic credential requests fetch directly so passwords stay out of the cache and the background task.
  - Repository, distribution, publication, and plugin-cache changes invalidate repository snapshots. Repository content and detail requests continue to use the caller's upstream credentials.

- **Friendlier, simpler UI** — `refactor(ui): replace Nexus-style UI with a calm, plain-language design`
  - Rewrote `static/css/app.css` as a neutral light/dark design system (off-white canvas, single blue accent, softer radii, sentence-case labels, utility classes, in-card disclosures) while keeping the WCAG focus, high-contrast, reduced-motion and coarse-pointer handling.
  - Replaced the dark Nexus top bar and Browse/Administration mode switcher in `templates/base.html` with one sidebar (Home, Browse, Search, Upload / Manage / Access / System), moved Pulp connection status to the sidebar footer with a page-level warning only when unreachable, and simplified `login.html` and `public_base.html`.
  - Redesigned every page template: 3-stat home with compact format list and recent tasks/activity, list-style browse, inspector with raw metadata behind "Advanced", search with "More filters", guided two-step upload, create forms in disclosures above full-width tables, `.tabs` Server page, card-per-method Sign-in settings, and per-tool disclosures on "Set up your tools".
  - Renamed sign-in methods in `src/auth/settings.rs` to plain language ("Single sign-on (OIDC)", "Reverse proxy sign-in", "Username and password", "API keys", "Docker registry sign-in"), added friendly API key scope descriptions (`src/routes/api_keys.rs`) and task names (`src/routes/tasks.rs`), and dropped now-unused template fields and upstream fetches (`src/routes/dashboard.rs`, `src/routes/system.rs`, `src/routes/browse.rs`).
  - Switched `serve_static` in `src/routes/mod.rs` from `max-age=3600` to ETag revalidation (`no-cache` + `304 Not Modified`) and extended `test_ui_accessibility_and_hig_compliance` to cover it; updated UI string assertions in `tests/integration_test.rs` to the new copy.

- **Scheduled syncs (cron templates)** — `feat(sync): add cron-scheduled remote syncs on the repository Sync tab`
  - Added `migrations/{sqlite,postgres}/0003_sync_schedules.sql` (`sync_schedules`) and `SyncScheduleRecord` / `NewSyncSchedule` CRUD in `src/db/`, including `claim_sync_schedule_run` (compare-and-set on `revision`) so a due run fires on exactly one replica.
  - Added dependency-free 5-field UTC cron parser `src/pulp/cron.rs` (lists, ranges, steps, names, `@daily`-style macros, Vixie dom/dow OR semantics, plain-language `describe()`), built-in `CRON_TEMPLATES` (hourly, every 6/12 hours, nightly, weekdays, weekly, monthly), and a 15-minute minimum interval (`parse_for_sync`).
  - Added `src/pulp/scheduler.rs` (`SyncScheduler`, spawned from `src/main.rs` when `SYNC_SCHEDULER_ENABLED`, tick `SYNC_SCHEDULER_TICK_SECONDS`): runs syncs as the schedule owner (`UpstreamAuth::UserContext`, no stored password), skips a run while the previous scheduled task is still running, collapses missed runs into one catch-up run, pauses the schedule on upstream 404, and audits as `repo:sync:scheduled` / `scheduler`.
  - Added `POST /repositories/{plugin}/{flavor}/{id}/schedules`, `/schedules/{schedule_id}/toggle` and `/schedules/{schedule_id}/delete` (CSRF, owner-or-admin, max 10 per repo, duplicate guard), a "Scheduled syncs" card on `?tab=sync` (`templates/repository_detail.html`, `initCronScheduleForms` in `static/js/app.js`), and schedule cleanup on repository delete.
  - Added `test_scheduled_sync_templates_and_runner` in `tests/integration_test.rs` and cron unit tests in `src/pulp/cron.rs`.

- **Repository overview and responsive catalog**
  - The signed-in overview reuses the caller's repository list for five alphabetical shortcuts and format counts. Unused formats live in a disclosure below the counts.
  - Shared Askama partials render the brand, repository rows, and filter input. Local Inter font files and their OFL license ship with the embedded assets. Narrow screens stack repository metadata and actions.

- **Container mirror remote creation**
  - The remote form requires the upstream image repository for `container/container` and the create handler sends it as `upstream_name`. Pull-through and other remote types keep their existing payloads.

- **Parallel GitHub Actions builds**
  - The AMD64 and ARM64 image jobs stage commit-specific images while Clippy and tests run. The multi-architecture publish job requires successful tests and builds for both architectures before updating release tags.

- **In-page request errors**
  - UI POST forms display a dismissible alert on failure, preserving form fields and selected files. Enhanced submissions receive redirect destinations through a response header. Native submissions and API clients retain their usual responses.
  - Registry-wide container pull-through remotes use Pulp's fixed on-demand download policy. Other remotes can use the server default or an explicit policy.

### Latest Verification Results
- `cargo clippy --all-targets -- -D warnings`: passed (0 warnings, 0 errors).
- `cargo test`: 18/18 integration + 3 cron unit tests passed (`test_scheduled_sync_templates_and_runner`, `unit_content_tree_builder`, `unit_maven_pom_parsing_and_generation`, `unit_crypto_roundtrip_and_api_keys`, `unit_maven_gav_and_dynamic_plugin_discovery`, `test_health_login_dashboard_and_csrf`, `test_oidc_login_autoprovision_and_remote_user_header`, `test_api_keys_proxy_docker_gateway_and_chunked_upload`, `test_trusted_proxy_sso_headers`, `test_nexus_browse_tree_inspector_search_and_admin_features`, `test_nexus_maven_multi_asset_upload_flow`, `test_security_realms_and_auth_settings_ui`, `test_logout_clears_sessions_and_prevents_relogin_loop`, `test_anonymous_public_repositories_view_and_isolation`, `test_ui_accessibility_and_hig_compliance`, `test_plugin_discovery_singleflight_and_public_catalog_cache`, `test_maven_sync_tab_pull_through_and_sync_guard`, `test_enriched_repo_cache_respects_user_and_domain`).
- `cargo build --release`: passed (`target/release/pulp-ui`).
- Gitea Actions run `2922` (`c844805`): 4/4 jobs passed (`Clippy & Tests`, `Build Image (amd64)`, `Build Image (arm64)`, `Create Multi-Arch Manifest`).
- Live cluster & `https://pulp.funkemunky.cc`: `Database/pulp-ui` applied (`pulp_ui`), `pulp-ui` `/readyz` reports Postgres connected & Pulp reachable, `/login` `200`, `/static/css/app.css` `200`, `/pulp/api/v3/status/` `200`, `/token/` `200`, `/v2/` `401` (`registry/2.0`).
- YAML/JSON/Python checks & `helm lint deploy/helm/pulp-ui` & `helm lint charts/pulp`: passed (0 failures).

### Pending / Optional Next Verification
- Run a live `docker build -t pulp-ui:latest .` and smoke test `docker compose --profile oidc up` against real Pulp 3 + Keycloak instances.
- Cancel orphaned Gitea Actions run `2920` (and pending `2921`) in the Gitea UI if still visible.
- Optional future improvements: PostgreSQL integration test against a live Postgres container; Helm chart `icon` field (info notice from `helm lint`); migrating `rustls` default provider to `aws-lc-rs` to drop the deprecation allowance; enabling direct Nextcloud OIDC in `pulp-ui` instead of `oauth2-proxy` headers if desired.

---

## Common Dev Commands

```bash
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
helm lint deploy/helm/pulp-ui
```
