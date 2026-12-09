"""MCP OAuth: the gateway as the sign-in server for the SciX MCP server. Grows phase by phase."""

from functools import wraps
from urllib.parse import urlencode, urlsplit, urlunsplit

from authlib.oauth2.rfc9207 import IssuerParameter
from flask import abort, current_app, request
from flask.sessions import SecureCookieSessionInterface

from apigateway.cimd import LOOPBACK_HOSTS

# The gateway is mounted at /v1 (wsgi.py), so every issuer ends in /v1. RFC 8414 §3.1 puts
# the well-known part before the issuer path. wsgi.py sends this one path to the app.
ISSUER_PATH = "/v1"
AUTHORIZATION_SERVER_METADATA_PATH = "/.well-known/oauth-authorization-server" + ISSUER_PATH
# Every OAuth endpoint lives under this prefix (authorize now; token and revoke in phase 3).
OAUTH_PATH_PREFIX = "/oauth/"
# The sign-in endpoint, under the issuer (https://scixplorer.org/v1/oauth/authorize).
AUTHORIZE_PATH = OAUTH_PATH_PREFIX + "authorize"
# Reply headers the OAuth endpoints need and the proxy service's header filter must keep.
# Phase 2 keeps Location (the /authorize redirects) and Cache-Control (no-store).
OAUTH_REPLY_HEADERS = ("Location", "Cache-Control")


def oauth_reply_headers(path: str) -> tuple:
    """The extra reply headers kept for a gateway path: the OAuth set under /oauth/, else none.

    One rule for every OAuth endpoint, so a new view cannot forget it.
    """
    if path.startswith(OAUTH_PATH_PREFIX):
        return OAUTH_REPLY_HEADERS
    return ()


def mcp_oauth_enabled(config=None) -> bool:
    """The one switch for every MCP OAuth phase: no issuer means MCP OAuth is off.

    Reads the current app's config, or `config` where no app context exists (init_app).
    """
    config = current_app.config if config is None else config
    return bool(config.get("MCP_OAUTH_ISSUER"))


def require_mcp_oauth(view):
    """Answers 404 while MCP OAuth is off, as if the route did not exist."""

    @wraps(view)
    def decorated(*args, **kwargs):
        if not mcp_oauth_enabled():
            abort(404)
        return view(*args, **kwargs)

    return decorated


def check_config(config) -> None:
    """Stops start-up on settings that would publish a broken document (no-op when issuer unset).

    Without it, a bad env value starts fine and every app fails discovery later.
    """
    issuer = config.get("MCP_OAUTH_ISSUER")
    if issuer and not _is_valid_issuer(issuer):
        raise ValueError(
            f"MCP_OAUTH_ISSUER must look like https://<host>{ISSUER_PATH} "
            f"(http only for localhost), got {issuer!r}"
        )

    # adsmutils keeps a non-JSON env value such as "mcp:read mcp:write" as one string.
    scopes = config.get("MCP_OAUTH_SCOPES_SUPPORTED")
    if issuer and not (
        isinstance(scopes, list)
        and scopes
        and all(isinstance(s, str) and s and " " not in s for s in scopes)
    ):
        raise ValueError(
            'MCP_OAUTH_SCOPES_SUPPORTED must be a JSON list like ["mcp:read","mcp:write"], '
            f"got {scopes!r}"
        )


def _is_valid_issuer(issuer) -> bool:
    """True if the issuer equals its own rebuilt form: https://<host>[:port]/v1.

    Apps compare it character by character, so a trailing slash, space, newline, empty "?"
    or "#", user:pass, uppercase host or written-out default port all break sign-in.
    Same rule as scix-mcp's checkOAuthConfig.
    """
    if not isinstance(issuer, str):
        return False
    parts = urlsplit(issuer)
    try:
        port = parts.port  # raises on an out-of-range or non-number port
    except ValueError:
        return False
    if parts.scheme not in ("https", "http") or not parts.hostname:
        return False
    # Plain http only for a gateway on the developer's own machine
    if parts.scheme == "http" and parts.hostname not in LOOPBACK_HOSTS:
        return False
    default_port = 443 if parts.scheme == "https" else 80
    port_part = f":{port}" if port not in (None, default_port) else ""
    return issuer == f"{parts.scheme}://{parts.hostname}{port_part}{ISSUER_PATH}"


class NoMetadataSessionInterface(SecureCookieSessionInterface):
    """Flask's cookie session, but the public metadata reply never saves it.

    Saving there would replace the user's cookie with an empty one (cookie path /v1) or
    echo their session in a reply any site can read (cookie path /, live today).
    """

    def save_session(self, app, session, response):
        if request.path != AUTHORIZATION_SERVER_METADATA_PATH:
            super().save_session(app, session, response)


class GatewayIssuerParameter(IssuerParameter):
    """Adds `iss` to sign-in redirects (RFC 9207), from the same setting as the metadata."""

    def get_issuer(self) -> str:
        return current_app.config["MCP_OAUTH_ISSUER"]


def authorization_server_metadata() -> dict:
    """The gateway's sign-in settings for apps (RFC 8414 §2). Endpoints are built in phase 3."""
    issuer = current_app.config["MCP_OAUTH_ISSUER"]
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}{AUTHORIZE_PATH}",
        "token_endpoint": f"{issuer}/oauth/token",
        "revocation_endpoint": f"{issuer}/oauth/revoke",
        # Public apps (no client secret), PKCE with SHA-256 only, CIMD instead of registration.
        "revocation_endpoint_auth_methods_supported": ["none"],
        "token_endpoint_auth_methods_supported": ["none"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "client_id_metadata_document_supported": True,
        "authorization_response_iss_parameter_supported": True,
        "scopes_supported": current_app.config["MCP_OAUTH_SCOPES_SUPPORTED"],
    }


def website_url(path: str, query: dict) -> str:
    """A page on the issuer's own host (the scixplorer.org website), e.g. login or error.

    Built from the issuer, so /authorize can only send the browser to our own site.
    """
    issuer = urlsplit(current_app.config["MCP_OAUTH_ISSUER"])
    return urlunsplit((issuer.scheme, issuer.netloc, path, urlencode(query), ""))


def login_url() -> str:
    """The website login, which returns to this same /authorize request (card 2.5a-b).

    The website's login accepts only a relative path in "next". We build that path from the
    issuer's path and our own endpoint, never from the request, so it always points to our
    sign-in endpoint. Only the request's parameters are copied, re-encoded.
    """
    issuer_path = urlsplit(current_app.config["MCP_OAUTH_ISSUER"]).path
    query = urlencode(list(request.args.items(multi=True)))
    return website_url(
        current_app.config["MCP_OAUTH_LOGIN_PATH"],
        {"next": f"{issuer_path}{AUTHORIZE_PATH}?{query}"},
    )


def error_page_url(code: str) -> str:
    """The website's sign-in error page with one fixed code, never free text (card 2.4e)."""
    return website_url(current_app.config["MCP_OAUTH_ERROR_PAGE_PATH"], {"error": code})
