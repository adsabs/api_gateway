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