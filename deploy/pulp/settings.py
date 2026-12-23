"""
Pulp 3 settings fragment for integrating with the `pulp-ui` Rust middleware.
Mount into `/etc/pulp/settings.d/99-pulp-ui.py` (or merge into `/etc/pulp/settings.py`).

IMPORTANT: Restrict network access to Pulp so ONLY `pulp-ui` (and trusted cluster ingress)
can reach Pulp with the `X-Remote-User` header!
"""

AUTHENTICATION_BACKENDS = [
    "pulpcore.app.authentication.PulpRemoteUserBackend",
    "django.contrib.auth.backends.ModelBackend",
    "pulpcore.backends.ObjectRolePermissionBackend",
]

REST_FRAMEWORK__DEFAULT_AUTHENTICATION_CLASSES = (
    "rest_framework.authentication.SessionAuthentication",
    "rest_framework.authentication.BasicAuthentication",
    "pulpcore.app.authentication.PulpRemoteUserAuthentication",
)

# Matches PULP_REMOTE_USER_HEADER in pulp-ui (default: X-Remote-User)
REMOTE_USER_ENVIRON_NAME = "HTTP_X_REMOTE_USER"

# Content & Docker Registry V2 token auth integration
CONTENT_ORIGIN = "http://localhost:8080"
TOKEN_SERVER = "http://localhost:8080/token/"
TOKEN_AUTH_DISABLED = False
TOKEN_SIGNATURE_ALGORITHM = "ES256"
PUBLIC_KEY_PATH = "/etc/pulp/certs/token_public_key.pem"
PRIVATE_KEY_PATH = "/etc/pulp/certs/token_private_key.pem"
