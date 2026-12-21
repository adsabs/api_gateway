from authlib.integrations.flask_oauth2 import AuthorizationServer
from authlib.oauth2.rfc6750 import BearerTokenGenerator
from flask_cors import CORS
from flask_login import LoginManager
from flask_marshmallow import Marshmallow
from flask_sqlalchemy import SQLAlchemy as FlaskSQLAlchemy
from flask_talisman import Talisman
from flask_wtf import CSRFProtect

from apigateway.mcp_oauth import GatewayIssuerParameter, McpCodeChallenge, new_token
from apigateway.models import base_model
from apigateway.services import (
    AuthService,
    CacheService,
    ClientMetadataService,
    KafkaProducerService,
    LimiterService,
    McpAuthorizationCodeGrant,
    McpRefreshTokenGrant,
    McpRevocationEndpoint,
    McpTokenExchangeGrant,
    ProxyService,
    RedisService,
    SecurityService,
    StorageService,
)

# Database
db = FlaskSQLAlchemy(model_class=base_model)
ma = Marshmallow()

# Auth
login_manager = LoginManager()
oauth2_server = AuthorizationServer()
# MCP OAuth: add `iss` to sign-in redirects. Registered here, once, because
# create_app() can run many times (tests) and each call would add it again.
oauth2_server.register_extension(GatewayIssuerParameter())
# MCP OAuth phase 3, registered once here for the same reason: apps sign in with the code
# grant and PKCE, renew with rotating refresh tokens and disconnect with RFC 7009 revoke.
oauth2_server.register_grant(McpAuthorizationCodeGrant, [McpCodeChallenge()])
oauth2_server.register_grant(McpRefreshTokenGrant)
oauth2_server.register_endpoint(McpRevocationEndpoint)
# MCP OAuth phase 4: scix-mcp trades an MCP token for an API token (RFC 8693, card 4.3)
oauth2_server.register_grant(McpTokenExchangeGrant)
# MCP tokens (scixmcp_ + 40 characters) for both grants. Per grant type, because init_app
# replaces the "default" generator.
for _grant_type in ("authorization_code", "refresh_token"):
    oauth2_server.register_token_generator(_grant_type, BearerTokenGenerator(new_token, new_token))

# Security
csrf = CSRFProtect()
cors = CORS()
talisman = Talisman()

# Services
security_service = SecurityService()
auth_service = AuthService()
proxy_service = ProxyService()
redis_service = RedisService()
limiter_service = LimiterService()
cache_service = CacheService()
kakfa_producer_service = KafkaProducerService()
storage_service = StorageService()
# MCP OAuth: checks an app's client_id URL and downloads its metadata document (CIMD)
client_metadata_service = ClientMetadataService()
