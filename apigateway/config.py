from os import environ

# General
DEBUG = True

# Mail
MAIL_DEFAULT_SENDER = "no-reply@adslabs.org"
VERIFY_URL = "https://ui.adsabs.harvard.edu/#user/account/verify"
SCIX_VERIFY_URL = "https://scixplorer.org/#user/account/verify"
SCIX_HOST_DOMAIN = "https://scixplorer.org"
ADS_HOST_DOMAIN = "https://ui.adsabs.harvard.edu"
BLOCK_DISPOSABLE_EMAIL_DOMAINS = True

# Feeback
FEEDBACK_FORMS_ORIGIN = "user_submission"
BBB_FEEDBACK_ORIGIN = "bbb_feedback"
FEEDBACK_ALLOWED_ORIGINS = [FEEDBACK_FORMS_ORIGIN, BBB_FEEDBACK_ORIGIN]

FEEDBACK_TEMPLATES = {
    "Missing References": {"file": "missing_references.txt"},
    "Associated Articles": {"file": "associated_articles.txt"},
    "Updated Record": {"file": "updated_record.txt", "update": True},
    "New Record": {"file": "new_record.txt", "new": True},
    "Bumblebee Feedback": {"file": "bumblebee_feedback.txt"},
}


FEEDBACK_EMAIL = "adshelp@cfa.harvard.edu"
FEEDBACK_EMAIL_SUBJECT_OVERRIDE = {
    "Missing References": "adsabs@cfa.harvard.edu",
}

FEEDBACK_SLACK_END_POINT = "https://hooks.slack.com/services/TOKEN/TOKEN"
FEEDBACK_SLACK_EMOJI = ":interrobang:"
FORM_SLACK_EMOJI = ":inbox_tray:"

# CORS
CORS_HEADERS = [
    "Content-Type",
    "X-BB-Api-Client-Version",
    "Authorization",
    "Accept",
]

CORS_DOMAINS = [
    "http://localhost:8000",
    "http://localhost:5000",
    "http://adslabs.org",
]

CORS_METHODS = ["GET", "OPTIONS", "POST"]


# Logging
LOGGING_LEVEL = "DEBUG"
LOG_STDOUT = False

# Database
SQLALCHEMY_DATABASE_URI = "postgresql://user:password@db:5432/gateway"
SQLALCHEMY_TRACK_MODIFICATIONS = False
SECRET_KEY = environ.get("PROXY_SECRET_KEY", "736563726574")

# Auth
OAUTH2_CLIENT_ID_SALT_LEN = 40
OAUTH2_CLIENT_SECRET_SALT_LEN = 40
GOOGLE_RECAPTCHA_ENDPOINT = "https://www.google.com/recaptcha/api/siteverify"
GOOGLE_RECAPTCHA_PRIVATE_KEY = "MY_PRIVATE_KEY"

# MCP OAuth: the gateway signs apps in to the SciX MCP server.
# Resource and scopes default to local dev values (scix-mcp on :8000); the issuer defaults
# to off. Dev, QA and prod set these as env vars in BeeHive (same name overrides the value here).
# Issuer: the gateway's OAuth identity. Apps compare it character by character.
# It is also the on/off switch: unset means MCP OAuth is off (metadata returns 404),
# so an env that does not set it (prod until the release) stays as it is today.
# Local: http://localhost:5000/v1 (docker-compose.yaml), Dev: https://dev.scixplorer.org/v1,
# QA: https://qa.scixplorer.org/v1, Prod: https://scixplorer.org/v1
# Must equal scix-mcp's SCIX_OAUTH_ISSUER (src/config.ts).
MCP_OAUTH_ISSUER = None
# Resource: the MCP server URL that MCP tokens are for. Prod: https://mcp.scixplorer.org/mcp
# Must equal scix-mcp's SCIX_MCP_RESOURCE (src/config.ts).
MCP_OAUTH_RESOURCE = "http://localhost:8000/mcp"
# Scopes we publish in metadata. mcp:write also covers sharing, transfer and library delete.
# Must equal scix-mcp's SCIX_OAUTH_SCOPES_SUPPORTED (src/oauth.ts).
MCP_OAUTH_SCOPES_SUPPORTED = ["mcp:read", "mcp:write"]
# Apps that may sign in (plan Q2: an allowlist at launch). One entry per app: a stable key
# (stored on the app's rows), the exact host and the exact path patterns. "{id}" in a path
# is one segment of letters, digits, "_" or "-", except the values in "reserved_ids"; that
# list keeps Codex's /oauth/codex/... URLs from matching ChatGPT's {id} pattern.
# Claude web, GitHub Copilot CLI, Zed and Google Antigravity were added on 2026-12-07
# (user), after their documents passed our checks; VS Code Insiders is off at launch. To add
# a QA-only entry, set the whole list as a JSON env var.
# "name" is our name for the app, which the consent page shows (phase 3).
MCP_OAUTH_ALLOWLIST = [
    {
        "key": "claude-code",
        "name": "Claude Code",
        "host": "claude.ai",
        "paths": ["/oauth/claude-code-client-metadata"],
    },
    {
        "key": "claude",
        "name": "Claude",
        "host": "claude.ai",
        "paths": ["/oauth/mcp-oauth-client-metadata"],
    },
    {
        "key": "codex",
        "name": "Codex",
        "host": "chatgpt.com",
        "paths": ["/oauth/codex/client.json", "/oauth/codex/{id}/client.json"],
    },
    {
        "key": "chatgpt",
        "name": "ChatGPT",
        "host": "chatgpt.com",
        "paths": ["/oauth/client.json", "/oauth/{id}/client.json"],
        "reserved_ids": ["codex"],
    },
    {
        "key": "vscode",
        "name": "Visual Studio Code",
        "host": "vscode.dev",
        "paths": ["/oauth/client-metadata.json"],
    },
    {
        "key": "copilot-cli",
        "name": "GitHub Copilot CLI",
        "host": "github.com",
        "paths": ["/copilot/cli/client-metadata.json"],
    },
    {
        "key": "zed",
        "name": "Zed",
        "host": "zed.dev",
        "paths": ["/oauth/client-metadata.json"],
    },
    {
        "key": "antigravity",
        "name": "Google Antigravity",
        "host": "antigravity.google",
        "paths": ["/oauth/client-metadata.json"],
    },
]
# Limits for downloading an app's metadata document (CIMD), plan task 2.5 and card 2.6.
# Seconds to wait to connect, and for each read of the reply (not a total for the download).
MCP_OAUTH_CIMD_TIMEOUT_SECONDS = 5
# Largest document accepted, counted after decompression ("5 KB", CIMD draft 10.11).
MCP_OAUTH_CIMD_MAX_BYTES = 5000
# At most this many new downloads per app host per minute, one count shared by all pods in
# Redis. If Redis is down there are no downloads (no in-memory fallback).
MCP_OAUTH_CIMD_FETCHES_PER_HOST_PER_MINUTE = 10
# At most this many downloads per signed-in user per minute, counted before the host
# count, so one account (or one browser that a cross-site page drives) cannot use up a
# host's shared count. The plan sets no number; 3 is a provisional value until the team
# decides.
MCP_OAUTH_CIMD_FETCHES_PER_USER_PER_MINUTE = 3
# Website pages /authorize sends the browser to, on the issuer's own host (scixplorer.org).
# The login page (nectar) returns to the relative path in its "next" parameter after login.
MCP_OAUTH_LOGIN_PATH = "/user/account/login"
# The sign-in error page (nectar, card 3.5) gets ?error=<fixed code> and nothing else.
# Built in nectar src/pages/user/account/oauth-error.tsx (branch feature/mcp-oauth-phase3).
MCP_OAUTH_ERROR_PAGE_PATH = "/user/account/oauth-error"
# The consent page (nectar, card 3.4) gets ?request=<id> and reads the details from the
# gateway. Built in nectar src/pages/user/account/oauth-consent.tsx (same branch).
MCP_OAUTH_CONSENT_PATH = "/user/account/oauth-consent"
# scix-mcp's client for the token exchange (phase 4, card 4.2): config only, no database row.
# It sends these with HTTP Basic auth. No secret (the default) means every exchange is
# refused with invalid_client. Dev, QA and prod set the secret from a BeeHive Secret, as
# env MCP_OAUTH_EXCHANGE_SECRET: not a config key, because adsmutils logs the value of each
# config key it overrides from env.
# Must equal scix-mcp's SCIX_OAUTH_CLIENT_ID and SCIX_OAUTH_CLIENT_SECRET. Spaces and line
# ends are cut, as scix-mcp does, so a Secret made from a file still matches.
MCP_OAUTH_EXCHANGE_CLIENT_ID = "scix-mcp"
MCP_OAUTH_EXCHANGE_CLIENT_SECRET = (environ.get("MCP_OAUTH_EXCHANGE_SECRET") or "").strip() or None

# Session
PERMANENT_SESSION_LIFETIME = 3600 * 24 * 365.25  # 1 year in seconds
SESSION_REFRESH_EACH_REQUEST = True
ANONYMOUS_BOOTSTRAP_USER_EMAIL = "anonymous@ads"
BOOTSTRAP_CLIENT_NAME = "BB client"
SESSION_COOKIE_PATH = "/v1"

# CSRF: on https, Flask-WTF also demands a same-host Referer. ProxyFix (app.py) makes the
# gateway see https, which would start that check and break posts from other hosts or
# with no Referer. False keeps CSRF exactly as before ProxyFix (token check only).
WTF_CSRF_SSL_STRICT = False

# Proxy service
PROXY_SERVICE_RESOURCE_ENDPOINT = "/resources"
PROXY_SERVICE_WEBSERVICES = {"http://192.168.1.187:8181": "/scan"}
PROXY_SERVICE_ALLOWED_HEADERS = ["Content-Type", "Content-Disposition"]

# Limiter service
LIMITER_SERVICE_SCALING_COST_ENABLED = True
LIMITER_SERVICE_SCALING_COST_THRESHOLD = 100
LIMITER_SERVICE_STORAGE_URI = "redis://redis:6379/0"
LIMITER_SERVICE_STRATEGY = "fixed-window"
LIMITER_SERVICE_GROUPS = {
    "example": {
        "counts": 1,
        "per_second": 3600 * 10,
        "patterns": ["/scan/metadata/*"],
    }
}

# Redis service
REDIS_SERVICE_URL = "redis://redis:6379/0"


# Cache service
CACHE_SERVICE_CACHE_TYPE = "RedisCache"
CACHE_SERVICE_REDIS_URI = (
    # NOTE: Do not use the same redis DB as other services
    "redis://redis:6379/1"
)

# Security service
SECURITY_SERVICE_SECRET_KEY = environ.get("ADSWS_SECRET_KEY", "secret")
SECURITY_SERVICE_PASSWORD_HASH = "pbkdf2_sha512"
SECURITY_SERVICE_VERIFY_PASSWORD_SALT = environ.get(
    "ADSWS_PASSWORD_SALT", SECURITY_SERVICE_SECRET_KEY
)
SECURITY_SERVICE_VERIFY_EMAIL_SALT = environ.get(
    "ADSWS_VERIFY_EMAIL_SALT", SECURITY_SERVICE_SECRET_KEY
)

BOOTSTRAP_SCOPES = []
USER_DEFAULT_SCOPES = ["user", "api"]
USER_API_DEFAULT_SCOPES = ["api"]

# Kafka producer service
KAFKA_PRODUCER_SERVICE_BOOTSTRAP_SERVERS = ["localhost:9092"]
KAFKA_PRODUCER_SERVICE_REQUEST_TOPIC = "gatewayRequests"
KAFKA_PRODUCER_SERVICE_REQUEST_TIMEOUT_MS = 500

OTEL_ENABLE_METRICS = False
ENABLE_OTEL = 'CONSOLE'
OTEL_SERVICE_NAME = "api-gateway"
OTEL_TRACES_ENDPOINT = "http://localhost:4318/v1/traces"
OTEL_METRICS_ENDPOINT = "http://localhost:4318/v1/metrics"