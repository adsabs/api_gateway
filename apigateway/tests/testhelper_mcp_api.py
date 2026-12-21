"""Shared by the MCP OAuth phase 4 tests: the token exchange request and fake /v1 API routes.

The routes go through the real ProxyService.register_service, so they get the same
decorators as in prod (OAuth check, rate limit). Only the downstream reply is fake.
"""

import base64
import time
from datetime import datetime
from unittest.mock import MagicMock, patch
from urllib.parse import quote

import pytest

from apigateway import extensions, mcp_oauth
from apigateway.models import OAuth2Client, OAuth2Token
from apigateway.tests.testhelper_mcp_flow import McpFlowTests, get_tokens

EXCHANGE_SECRET = "test-exchange-secret"
LIB = "bMF6Lm0LT4-Qs0rUPzxKmA"
# A real bibcode with "&" and dots; the test client sends it percent-encoded
NOTE = f"/biblib/notes/{LIB}/2019A%26A...625A.136S"

# The 17 calls scix-mcp makes (spec section 3): method, path, scope. Rows 1-7 read.
SCIX_MCP_CALLS = [
    ("GET", "/search/query", "mcp:read"),
    ("POST", "/export/bibtex", "mcp:read"),
    ("POST", "/metrics", "mcp:read"),
    ("GET", "/biblib/libraries", "mcp:read"),
    ("GET", f"/biblib/libraries/{LIB}", "mcp:read"),
    ("GET", f"/biblib/permissions/{LIB}", "mcp:read"),
    ("GET", NOTE, "mcp:read"),
    ("POST", "/biblib/libraries", "mcp:write"),
    ("DELETE", f"/biblib/documents/{LIB}", "mcp:write"),
    ("PUT", f"/biblib/documents/{LIB}", "mcp:write"),
    ("POST", f"/biblib/documents/{LIB}", "mcp:write"),
    ("POST", f"/biblib/libraries/operations/{LIB}", "mcp:write"),
    ("POST", f"/biblib/permissions/{LIB}", "mcp:write"),
    ("POST", f"/biblib/transfer/{LIB}", "mcp:write"),
    ("PUT", NOTE, "mcp:write"),
    ("POST", NOTE, "mcp:write"),
    ("DELETE", NOTE, "mcp:write"),
]

# Calls a route accepts but scix-mcp never makes. Each reaches the OAuth check.
OTHER_CALLS = {
    "other service": ("GET", "/vault/query"),
    "other search route": ("POST", "/search/bigquery"),
    "other biblib route": ("GET", "/biblib/classic"),
    "wrong method": ("DELETE", f"/biblib/libraries/{LIB}"),
    "wrong method on search": ("POST", "/search/query"),
    "extra segment": ("GET", f"/biblib/libraries/{LIB}/extra"),
    "id with a dot": ("GET", "/biblib/libraries/bad.id"),
    "id of 65 characters": ("GET", "/biblib/libraries/" + "a" * 65),
    "export format with a digit": ("POST", "/export/bibtex2"),
    "dot-dot bibcode": ("GET", f"/biblib/notes/{LIB}/.."),
    "dot bibcode": ("GET", f"/biblib/notes/{LIB}/."),
    # The proxy's urljoin cuts a segment at ?, # or ; and drops tab, CR and LF, so each of
    # these would become a dot segment or a query string downstream
    "dot-dot and ? bibcode": ("GET", f"/biblib/notes/{LIB}/..%3F"),
    "dot-dot and # bibcode": ("GET", f"/biblib/notes/{LIB}/..%23"),
    "dot-dot and ; bibcode": ("GET", f"/biblib/notes/{LIB}/..%3Bx"),
    "dot-dot with a line feed": ("GET", f"/biblib/notes/{LIB}/.%0A."),
    "query string in the bibcode": ("GET", f"/biblib/notes/{LIB}/x%3Fa%3Db"),
    # Double-encoded dots: the route sees %2e, and requests decodes it back to a dot
    "encoded dot-dot bibcode": ("GET", f"/biblib/notes/{LIB}/%252e%252e"),
    "half-encoded dot-dot bibcode": ("GET", f"/biblib/notes/{LIB}/.%252E"),
    "encoded dot bibcode": ("GET", f"/biblib/notes/{LIB}/%252e"),
}

# Resource documents of the fake services, as each service's /resources would send them.
# Routes declare scopes like the real ones (biblib: "user"); exchanged tokens skip them (D3).
SERVICES = {
    "http://search": ("/search", {"/query": ["GET", "POST"], "/bigquery": ["POST"]}),
    "http://export": ("/export", {"/<format>": ["POST"]}),
    "http://metrics": ("/metrics", {"/": ["POST"]}),
    "http://vault": ("/vault", {"/query": ["GET"]}),
    "http://biblib": (
        "/biblib",
        {
            "/libraries": ["GET", "POST"],
            "/libraries/<string:library>": ["GET", "DELETE"],
            # Only so an extra segment reaches the OAuth check instead of a 404
            "/libraries/<string:library>/<string:extra>": ["GET"],
            "/libraries/operations/<string:library>": ["POST"],
            "/permissions/<string:library>": ["GET", "POST"],
            "/documents/<string:library>": ["POST", "PUT", "DELETE"],
            "/notes/<string:library>/<string:document>": ["GET", "POST", "PUT", "DELETE"],
            "/transfer/<string:library>": ["POST"],
            "/classic": ["GET"],
        },
    ),
}


def basic(client_id="scix-mcp", secret=EXCHANGE_SECRET) -> dict:
    """The Authorization header of RFC 6749 §2.3.1: both parts URL-encoded."""
    pair = f"{quote(client_id, safe='')}:{quote(secret, safe='')}"
    return {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()}


def exchange_token(client, subject_token, headers=None, **form):
    """POST /oauth/token with a token exchange; a field set to None is left out."""
    data = {
        "grant_type": mcp_oauth.TOKEN_EXCHANGE_GRANT_TYPE,
        "subject_token": subject_token,
        "subject_token_type": mcp_oauth.ACCESS_TOKEN_TYPE,
        **form,
    }
    return client.post(
        mcp_oauth.TOKEN_PATH,
        data={k: v for k, v in data.items() if v is not None},
        headers=basic() if headers is None else headers,
    )


def call(client, method, path, token):
    return client.open(path, method=method, headers={"Authorization": f"Bearer {token}"})


def add_old_kind_token(user_id, access_token, scope, personal):
    """A personal token (is_personal) or a website token, each with its own client row."""
    row = OAuth2Client(user_id=user_id, client_id=f"client-{access_token}", client_id_issued_at=0)
    extensions.db.session.add(row)
    extensions.db.session.flush()
    extensions.db.session.add(
        OAuth2Token(
            client_id=row.id,
            user_id=user_id,
            access_token=access_token,
            token_type="Bearer",
            scope=scope,
            is_personal=personal,
            # As AuthService makes them: a personal token lives until 2050, a website token
            # (bootstrap) for BOOTSTRAP_TOKEN_EXPIRES
            expires_in=int(datetime(2050, 1, 1).timestamp() - time.time()) if personal else 3600,
            issued_at=int(time.time()),
        )
    )
    extensions.db.session.commit()


class McpApiTests(McpFlowTests):
    """McpFlowTests with the exchange secret set and, before any request, the fake routes."""

    @pytest.fixture(scope="class", autouse=True)
    def fake_api_routes(self, app):
        # register_service adds to the app the proxy service was last set up with; this
        # class's app, so point it there for the call
        def resource_document(base_url):
            return {
                path: {"methods": methods, "scopes": ["user"] if "biblib" in base_url else []}
                for path, methods in SERVICES[base_url][1].items()
            }

        with patch.object(extensions.proxy_service, "_app", app), patch.object(
            extensions.proxy_service, "_fetch_resource_document", resource_document
        ):
            for base_url, (deploy_path, _) in SERVICES.items():
                extensions.proxy_service.register_service(base_url, deploy_path)

    @pytest.fixture(autouse=True)
    def downstream(self, app, monkeypatch):
        # Every downstream service answers 200 with an empty JSON body; records the calls
        session = MagicMock()
        reply = MagicMock(status_code=200, content=b"{}", headers={})
        for method in ("get", "post", "put", "delete"):
            getattr(session.return_value, method).return_value = reply
        monkeypatch.setattr("requests.Session", session)
        monkeypatch.setitem(app.config, "MCP_OAUTH_EXCHANGE_CLIENT_SECRET", EXCHANGE_SECRET)
        return session.return_value

    def api_token(self, client, app, scope="mcp:read", mcp_token=None) -> str:
        """An exchanged API token: a sign-in (unless an MCP token is given), then the exchange."""
        mcp_token = mcp_token or get_tokens(client, app, scope=scope)["access_token"]
        response = exchange_token(client, mcp_token)
        assert response.status_code == 200, response.data
        return response.get_json(force=True)["access_token"]
