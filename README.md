# Pulp UI & Middleware

A single-binary **Rust** web UI and authentication middleware for **Pulp 3**, built with **Axum 0.8 + Askama + HTMX** and **SQLx (SQLite / PostgreSQL)**.

It sits in front of Pulp 3 to provide a unified management UI, **OIDC / SSO** authentication, **scoped API keys** bound to Pulp usernames, a **Docker Registry V2 + Token Auth gateway**, an **authenticated Pulp REST API & content proxy**, and support for **every Pulp 3 package/repository plugin**.

---

## Architecture

```
Browser / HTMX UI ───────┐
Docker / Podman CLI ─────┼──▶ pulp-ui (Rust / Axum Middleware) ──▶ Pulp 3 API & Content App
curl / CI / Cargo / APT ─┘         │        │                          (REMOTE_USER / Basic /
                                   │        ▼                           Service Account /
                                   │   SQLite / Postgres                /v2/ + /token/)
                                   │   (sessions, api_keys,
                                   │    oidc_states, audit_log)
                                   ▼
                             OIDC Provider
                        (Keycloak / Authentik / etc.)
```

- **Zero runtime CDN dependencies**: Templates are compiled by Askama and static assets (`app.css`, `app.js`, vendored `htmx.min.js`) are embedded via `rust-embed`.
- **SQLite by default, PostgreSQL for HA**: Works as a single container with a mounted `/data` volume, or scales horizontally across Kubernetes replicas with PostgreSQL + HPA.
- **Zero-buffer streaming proxies**: Docker image layers and large package uploads stream directly between clients and Pulp without buffering in RAM.

---

## Features & Supported Pulp Plugins

### Core Workflows
- **Users, Groups & RBAC Roles**: Full CRUD on Pulp users, password updates, group management, custom role creation, and global/object-scoped role assignments.
- **Repositories**: Create, filter, search, inspect versions, sync from remotes, publish metadata, manage distributions, and delete repositories across all plugins.
- **Artifacts & Uploads**: Browse repository content and raw artifacts, trigger orphan cleanup, and upload artifacts with **automatic Chunked Upload API** switching for large files.
- **Docker Client Authentication**: Standards-compliant `/v2/` + `/token/` gateway with `WWW-Authenticate` realm and `Location` header rewriting (so `docker push` stays routed through the middleware).
- **Scoped API Keys (`pui_...`)**: Stored only as Argon2id hashes, bound to a Pulp username, supporting granular scopes (`api:read`, `api:write`, `docker:pull`, `docker:push`, `content:read`, `content:write`, `*`), expiration, revocation, and audit logging.
- **Native Pulp Cargo Tokens**: Create/list tokens via `/pulp/api/v3/cargo/tokens/` when `pulp_rust` is installed.
- **OIDC / SSO Login**: Authorization Code flow with **PKCE (S256)**, CSRF `state`, `nonce` verification, configurable username/groups claims, admin group mapping, and optional Pulp user auto-provisioning.
- **Tasks, Domains, Content Guards, Signing Services & Raw API Console**: Auto-refreshing HTMX task tracker, multi-domain switcher, audit log, and interactive CLI/Docker setup generator.

### Built-in + Auto-Discovered Pulp 3 Plugins

| Plugin | Badge | Repository Flavors | Upload / Client Workflow |
|--------|-------|-------------------|-------------------------|
| `pulp_container` | `OCI` | `container`, `container-push` | Docker/Podman Registry V2 + tag/untag UI |
| `pulp_deb` | `APT` | `deb/apt` (pubs: `apt`, `verbatim`) | `.deb` upload with distribution/component |
| `pulp_rust` | `CARGO` | `rust/rust` | Cargo sparse registry + native Cargo tokens |
| `pulp_maven` | `MVN` | `maven/maven` | `.pom`/`.jar`/`.war` upload with GAV coordinates |
| `pulp_rpm` | `RPM` | `rpm/rpm` | `.rpm` upload & repodata publication |
| `pulp_python` | `PYPI` | `python/python` (pub/dist: `pypi`) | `.whl`/`.tar.gz` upload & simple index |
| `pulp_npm` | `NPM` | `npm/npm` | `.tgz` package upload |
| `pulp_file` | `FILE` | `file/file` | Arbitrary files & ISOs |
| `pulp_ansible` | `ANS` | `ansible/ansible` | Collection & role management |
| `pulp_gem` | `GEM` | `gem/gem` | `.gem` package upload |
| `pulp_ostree` | `OST` | `ostree/ostree` | Commits & refs |
| *Any other plugin* | Auto | Discovered via `/pulp/api/v3/status/` & `/docs/api.json` | Generic artifact upload & repo browsing |

---

## Configuring Pulp 3 Upstream Authentication

Mount [deploy/pulp/settings.py](deploy/pulp/settings.py) into Pulp at `/etc/pulp/settings.d/99-pulp-ui.py` (or merge its settings into `/etc/pulp/settings.py`):

- Sets `PulpRemoteUserAuthentication` with `REMOTE_USER_ENVIRON_NAME = "HTTP_X_REMOTE_USER"` so OIDC sessions and API keys authenticate cleanly as the target Pulp username.
- Configures `CONTENT_ORIGIN` and `TOKEN_SERVER` to point to `pulp-ui`'s `PUBLIC_URL`.

> **Security Note:** Restrict network access so only `pulp-ui` (or trusted cluster ingress) can send `X-Remote-User` headers directly to Pulp.

---

## Quick Start (Docker Compose)

```bash
# Start Pulp 3 + pulp-ui
docker compose up --build

# Or include a pre-configured Keycloak IdP for local OIDC testing
# (realm: pulp, user: alice / alice-password, group: pulp-admins)
OIDC_ENABLED=true docker compose --profile oidc up --build
```

Open **http://localhost:8080** and sign in with `admin` / `password` (or click **Sign in with OIDC / SSO** when Keycloak is enabled).

---

## Using API Keys with Clients

Generate an API key under **API Keys & Tokens** (format: `pui_<prefix>_<secret>`):

```bash
# Docker / Podman login (pass your Pulp username or `_token`, and the API key as password)
docker login localhost:8080 -u alice -p pui_xxxxxxxx_...
docker tag my-app:latest localhost:8080/team/my-app:latest
docker push localhost:8080/team/my-app:latest

# Pulp REST API / curl / CI
curl -H "Authorization: Bearer pui_xxxxxxxx_..." http://localhost:8080/pulp/api/v3/status/
curl -H "X-API-Key: pui_xxxxxxxx_..." http://localhost:8080/pulp/api/v3/repositories/file/file/

# Cargo sparse registry (.cargo/config.toml)
# [registries.pulp]
# index = "sparse+http://localhost:8080/pulp/cargo/<base_path>/index/"

# APT (/etc/apt/auth.conf.d/pulp.conf)
# machine localhost:8080 login alice password pui_xxxxxxxx_...

# Maven (~/.m2/settings.xml)
# <server><id>pulp</id><username>alice</username><password>pui_xxxxxxxx_...</password></server>

# Python pip
pip install --index-url http://localhost:8080/pypi/<base_path>/simple/ <package>
```

---

## Kubernetes Deployment

### Option A: Kustomize (plain manifests)
Edit `deploy/k8s/configmap.yaml`, copy `deploy/k8s/secret.example.yaml` to `secret.yaml` with real values, then:

```bash
kubectl apply -k deploy/k8s/
```

### Option B: Helm Chart
```bash
# Single-replica SQLite with PVC
helm upgrade --install pulp-ui deploy/helm/pulp-ui \
  --namespace pulp-ui --create-namespace \
  --set config.publicUrl=https://pulp.example.com \
  --set pulp.url=http://pulp-api-svc.pulp.svc.cluster.local:24817 \
  --set ingress.enabled=true \
  --set oidc.enabled=true \
  --set oidc.issuerUrl=https://sso.example.com/realms/pulp \
  --set oidc.clientId=pulp-ui \
  --set secrets.oidcClientSecret=YOUR_SECRET \
  --set secrets.sessionSecret=$(openssl rand -hex 32)

# Multi-replica HA with PostgreSQL + HPA
helm upgrade --install pulp-ui deploy/helm/pulp-ui \
  --namespace pulp-ui --create-namespace \
  --set database.type=postgresql \
  --set database.url="postgres://pulpui:PASS@postgres:5432/pulpui?sslmode=require" \
  --set autoscaling.enabled=true
```

---

## Environment Variables Reference

| Variable | Default | Description |
|----------|---------|-------------|
| `BIND_ADDR` | `0.0.0.0:8080` | HTTP bind address |
| `PUBLIC_URL` | `http://localhost:8080` | Externally reachable URL (used for OIDC callback, Docker realm, `Location` rewrites) |
| `LOG_FORMAT` | `pretty` | `pretty` or `json` |
| `MAX_UPLOAD_MB` | `2048` | Max browser form upload size (streaming `/v2/` proxy has no limit) |
| `CHUNK_UPLOAD_THRESHOLD_MB` | `16` | Switch to Pulp Chunked Upload API above this size |
| `CHUNK_SIZE_MB` | `8` | Chunk size for Pulp Chunked Uploads |
| `DATABASE_URL` | `sqlite://./pulp-ui.db?mode=rwc` | SQLite or `postgres://...` URL |
| `PULP_URL` | `http://localhost:8081` | Upstream Pulp 3 base URL |
| `PULP_INSECURE_TLS` | `false` | Allow self-signed TLS certs for Pulp/OIDC |
| `PULP_AUTH_MODE` | `hybrid` | `hybrid`, `remote_user`, `basic`, or `service_account` |
| `PULP_REMOTE_USER_HEADER` | `X-Remote-User` | Header sent upstream matching Pulp `REMOTE_USER_ENVIRON_NAME` |
| `PULP_PROXY_SHARED_SECRET_HEADER` | — | Optional shared-secret header name |
| `PULP_PROXY_SHARED_SECRET` | — | Optional shared-secret header value |
| `PULP_ADMIN_USERNAME` | — | Optional Pulp admin/service account for OIDC auto-provisioning |
| `PULP_ADMIN_PASSWORD` | — | Optional Pulp admin/service account password |
| `PULP_DEFAULT_DOMAIN` | `default` | Default Pulp domain |
| `SYNC_SCHEDULER_ENABLED` | `true` | Run cron-scheduled repository syncs (set on the repository Sync tab) |
| `SYNC_SCHEDULER_TICK_SECONDS` | `30` | How often the scheduler checks for due syncs |
| `SESSION_SECRET` | *(auto-generated)* | Secret for AES-256-GCM credential encryption (set persistently in prod!) |
| `SESSION_TTL_HOURS` | `24` | Browser session lifetime |
| `COOKIE_SECURE` | `true` for https | Set `Secure` flag on session cookie |
| `AUTH_ENABLE_BASIC_LOGIN` | `true` | Allow username/password login on `/login` |
| `OIDC_ENABLED` | `false` | Enable OIDC / SSO authentication |
| `OIDC_ISSUER_URL` | — | OIDC discovery issuer URL |
| `OIDC_CLIENT_ID` | — | OIDC client ID |
| `OIDC_CLIENT_SECRET` | — | OIDC client secret |
| `OIDC_REDIRECT_URL` | `{PUBLIC_URL}/auth/oidc/callback` | Callback URL registered with IdP |
| `OIDC_SCOPES` | `openid profile email` | Space/comma-separated scopes |
| `OIDC_USERNAME_CLAIM` | `preferred_username` | Claim mapped to Pulp username |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim mapped to groups (supports dot paths like `realm_access.roles`) |
| `OIDC_ADMIN_GROUPS` | — | Comma-separated groups granted UI admin privileges |
| `OIDC_AUTO_PROVISION_USER` | `true` | Auto-create missing OIDC users in Pulp via service account |
| `DOCKER_GATEWAY_ENABLED` | `true` | Enable `/v2/` and `/token/` gateway |
| `DOCKER_SERVICE_NAME` | host of `PUBLIC_URL` | `service` claim in Docker Bearer auth challenges |
| `DOCKER_TOKEN_MODE` | `proxy_pulp` | `proxy_pulp` or `local_sign` |
| `DOCKER_TOKEN_PRIVATE_KEY_PATH` | — | PEM path (ES256/RS256) when `DOCKER_TOKEN_MODE=local_sign` |
| `DOCKER_TOKEN_ISSUER` | `pulp-ui` | JWT `iss` claim in `local_sign` mode |
| `DOCKER_TOKEN_TTL_SECONDS` | `900` | JWT TTL in `local_sign` mode |

---

## CI / Gitea Actions

The workflow at [.gitea/workflows/docker-image.yaml](.gitea/workflows/docker-image.yaml) automatically runs `cargo clippy --all-targets -- -D warnings` and `cargo test` inside the `rust:1-bookworm` container (matching `Dockerfile`), builds native multi-arch container images via a matrix on `ubuntu-latest` (`linux/amd64`) and `ubuntu-arm64` (`linux/arm64`) **without QEMU**, pushes each arch by digest (with per-arch registry caching `:buildcache-<arch>`), and merges them into a single multi-arch OCI manifest list (`docker buildx imagetools create`) pushed to the Gitea Container Registry (`gitea.funkemunky.cc/funkemunky/pulp-ui`) on pushes to `master`/`main` and `v*` tags (pull requests build without pushing).

Optional repository variables/secrets:
- `REGISTRY` (var) — overrides the registry host derived from `github.server_url` (default: `gitea.funkemunky.cc`).
- `REGISTRY_USERNAME` (var) — overrides `github.actor` for registry login.
- `REGISTRY_TOKEN` (secret) — overrides `GITHUB_TOKEN` (use a Gitea PAT with `write:package` scope if your instance requires one).

---

## Development & Testing

```bash
cargo test
cargo clippy --all-targets
cargo build --release
```
