"""MCP OAuth: the gateway as the sign-in server for the SciX MCP server. Grows phase by phase."""

import hashlib
import re
import secrets
import string
from functools import wraps
from urllib.parse import urlencode, urlsplit, urlunsplit

from authlib.oauth2.rfc6749 import InvalidRequestError, InvalidScopeError
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oauth2.rfc9207 import IssuerParameter
from flask import abort, current_app, request
from flask.sessions import SecureCookieSessionInterface

from apigateway.cimd import LOOPBACK_HOSTS
from apigateway.exceptions import InvalidTargetError

# The gateway is mounted at /v1 (wsgi.py), so every issuer ends in /v1. RFC 8414 §3.1 puts
# the well-known part before the issuer path. wsgi.py sends this one path to the app.
ISSUER_PATH = "/v1"
AUTHORIZATION_SERVER_METADATA_PATH = "/.well-known/oauth-authorization-server" + ISSUER_PATH
# Every OAuth endpoint lives under this prefix.
OAUTH_PATH_PREFIX = "/oauth/"
# The sign-in endpoint, under the issuer (https://scixplorer.org/v1/oauth/authorize).
AUTHORIZE_PATH = OAUTH_PATH_PREFIX + "authorize"
# The consent request (details and the Allow/Deny post), the token and revoke endpoints.
# The metadata document builds its token and revoke URLs from these.
CONSENT_PATH = OAUTH_PATH_PREFIX + "consent/<string:request_id>"
TOKEN_PATH = OAUTH_PATH_PREFIX + "token"
REVOKE_PATH = OAUTH_PATH_PREFIX + "revoke"
# Reply headers the OAuth endpoints need and the proxy service's header filter must keep.
# Location (redirects), Cache-Control and Pragma (token replies, RFC 6749 §5.1).
OAUTH_REPLY_HEADERS = ("Location", "Cache-Control", "Pragma")
# Lifetimes in seconds: the consent request and the one-time code 10 minutes (cards 3.4e,
# 3.6b), an access token 1 hour, a token chain 30 days from consent (card 3.7c).
REQUEST_SECONDS = CODE_SECONDS = 600
ACCESS_TOKEN_SECONDS = 3600
CHAIN_SECONDS = 30 * 24 * 3600
# RFC 8693 token exchange (phase 4, card 4.3): scix-mcp trades an MCP access token for a
# short API token. Both sides are access tokens; no other token type is accepted.
TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"

# The calls an exchanged API token may make (card 4.4): the 17 that scix-mcp's tools make,
# by method, path inside the /v1 mount, and the scope each needs. mcp:write also passes the
# mcp:read rows (plan decision 10). Bodies are not checked; biblib checks ownership.
# scix-mcp's test/gateway-contract.test.ts holds a copy and runs every tool against it:
# change both together.
READ_SCOPE = "mcp:read"
WRITE_SCOPE = "mcp:write"
# scix-mcp's libraryIdSegment rule
_ID = r"[A-Za-z0-9_-]{1,64}"
# One decoded path segment, but not "." or "..": the proxy joins the path onto the service
# URL, which would turn a dot segment into a call to another endpoint. urljoin also cuts a
# segment at ?, # or ; and drops whitespace, so those characters are refused too. requests
# decodes unreserved escapes such as %2e back to a dot, so % is refused (no bibcode has it).
_BIBCODE = r"(?!\.\.?$)[^/?#;%\s\x00-\x1f\x7f]+"
ALLOWED_CALLS = tuple(
    (method, re.compile(path), scope)
    for method, path, scope in (
        ("GET", "/search/query", READ_SCOPE),
        ("POST", "/export/[a-z]+", READ_SCOPE),
        ("POST", "/metrics", READ_SCOPE),
        ("GET", "/biblib/libraries", READ_SCOPE),
        ("GET", f"/biblib/libraries/{_ID}", READ_SCOPE),
        ("GET", f"/biblib/permissions/{_ID}", READ_SCOPE),
        ("GET", f"/biblib/notes/{_ID}/{_BIBCODE}", READ_SCOPE),
        ("POST", "/biblib/libraries", WRITE_SCOPE),
        ("DELETE", f"/biblib/documents/{_ID}", WRITE_SCOPE),
        ("PUT", f"/biblib/documents/{_ID}", WRITE_SCOPE),
        ("POST", f"/biblib/documents/{_ID}", WRITE_SCOPE),
        ("POST", f"/biblib/libraries/operations/{_ID}", WRITE_SCOPE),
        ("POST", f"/biblib/permissions/{_ID}", WRITE_SCOPE),
        ("POST", f"/biblib/transfer/{_ID}", WRITE_SCOPE),
        ("PUT", f"/biblib/notes/{_ID}/{_BIBCODE}", WRITE_SCOPE),
        ("POST", f"/biblib/notes/{_ID}/{_BIBCODE}", WRITE_SCOPE),
        ("DELETE", f"/biblib/notes/{_ID}/{_BIBCODE}", WRITE_SCOPE),
    )
)


def oauth_reply_headers(path: str) -> tuple:
    """The extra reply headers kept for a gateway path: the OAuth set under /oauth/, else none.

    One rule for every OAuth endpoint, so a new view cannot forget it.
    """
    if path.startswith(OAUTH_PATH_PREFIX):
        return OAUTH_REPLY_HEADERS
    return ()


def hash_secret(value: str) -> str:
    """SHA-256 of a token or code. Only this is stored, so a database leak gives no token.

    Plain SHA-256 is enough: the values are 40+ random characters, not passwords.
    """
    return hashlib.sha256(value.encode()).hexdigest()


def new_token(**_kwargs) -> str:
    """A new MCP access or refresh token: scixmcp_ and 40 random letters and digits (card 3.1c).

    The prefix lets scix-mcp and leak scanners tell MCP tokens from personal tokens.
    """
    alphabet = string.ascii_letters + string.digits
    return "scixmcp_" + "".join(secrets.choice(alphabet) for _ in range(40))


def allowed_call(method: str, path: str, scopes: list) -> bool:
    """True if an exchanged API token with `scopes` may make this call (card 4.4).

    `path` is Flask's request.path (inside the /v1 mount). The whole path must match a row.
    """
    return any(
        method == allowed_method
        and pattern.fullmatch(path)
        and (scope in scopes or WRITE_SCOPE in scopes)
        for allowed_method, pattern, scope in ALLOWED_CALLS
    )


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


class McpCodeChallenge(CodeChallenge):
    """PKCE as MCP apps must use it, and the `resource` and scope checks (cards 3.3a-c).

    authlib lets a request without code_challenge pass and takes "plain" when no method is
    sent, so S256 must be named. authlib has no RFC 8707 `resource` check; it sits in the
    same hook, so a request with several faults always gets the same error.
    """

    def validate_code_challenge(self, grant, redirect_uri):
        if grant.request.payload.data.get("code_challenge_method") != "S256":
            raise InvalidRequestError("'code_challenge_method' must be S256")
        # With the method named, authlib refuses a missing or malformed code_challenge
        super().validate_code_challenge(grant, redirect_uri)
        # Given once and equal to our MCP server's URL
        if grant.request.payload.datalist.get("resource") != [
            current_app.config["MCP_OAUTH_RESOURCE"]
        ]:
            raise InvalidTargetError()
        # authlib has dropped unknown scopes (card 3.3c) but keeps repeats; each scope once,
        # so the consent page and the token list it once (final review, 2026-12-09)
        grant.request.scope = known_scope(
            grant.request.scope, current_app.config["MCP_OAUTH_SCOPES_SUPPORTED"]
        )
        # With none left, the token could do nothing, so the app is told now, not after an
        # empty consent page (user, 2026-12-09).
        if not grant.request.scope:
            raise InvalidScopeError()


def known_scope(requested, allowed) -> str:
    """The requested scopes that are in `allowed`, each once, in the app's order.

    /authorize and refresh both use it, so they drop the same scopes the same way.
    """
    allowed = set(allowed)
    return " ".join(dict.fromkeys(s for s in (requested or "").split() if s in allowed))


def authorization_server_metadata() -> dict:
    """The gateway's sign-in settings for apps (RFC 8414 §2)."""
    issuer = current_app.config["MCP_OAUTH_ISSUER"]
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}{AUTHORIZE_PATH}",
        "token_endpoint": f"{issuer}{TOKEN_PATH}",
        "revocation_endpoint": f"{issuer}{REVOKE_PATH}",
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
