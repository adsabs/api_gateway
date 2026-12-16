"""Shared by the MCP OAuth phase 3 tests: one sign-in, from /authorize to the tokens.

The same steps as a real app and its user: authorize, read the consent details, post Allow,
trade the code. Every step is a real request to the test app.
"""

import json
from urllib.parse import parse_qs, urlsplit

import pytest
from authlib.oauth2.rfc7636 import create_s256_code_challenge

from apigateway import mcp_oauth
from apigateway.tests.testhelper_cimd_documents import CLAUDE_CODE

ISSUER = "http://localhost:5000/v1"
REDIRECT = "http://localhost:53122/callback"
# RFC 7636 appendix B
VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CONSENT = "/oauth/consent/"


class McpFlowTests:
    # These tests send requests, so they run on an app of their own (conftest class_app).
    # This `app` replaces the module's inside the class, also for the fixtures that take it.
    @pytest.fixture(scope="class")
    def app(self, class_app):
        return class_app

    @pytest.fixture
    def client(self, app, fake_downloads, fresh_session, signed_in):
        # Alice signed in; the app's document comes from the stored real one
        return app.test_client()


def query_of(location: str) -> dict:
    """The query of a redirect, one value per name."""
    return {name: values[0] for name, values in parse_qs(urlsplit(location).query).items()}


def body(response) -> dict:
    """The JSON body. The test app's header filter drops Content-Type, so get_json() is None."""
    return json.loads(response.data)


def authorize(client, app, **params):
    """GET /authorize with a good request; a parameter set to None is left out."""
    query = {
        "client_id": CLAUDE_CODE,
        "redirect_uri": REDIRECT,
        "response_type": "code",
        "scope": "mcp:read",
        "state": "xyz",
        "code_challenge": create_s256_code_challenge(VERIFIER),
        "code_challenge_method": "S256",
        "resource": app.config["MCP_OAUTH_RESOURCE"],
        **params,
    }
    query = {name: value for name, value in query.items() if value is not None}
    return client.get(mcp_oauth.AUTHORIZE_PATH, query_string=query)


def request_id_of(response) -> str:
    """The consent request id in the redirect to the website's consent page."""
    return query_of(response.headers["Location"])["request"]


def decide(client, request_id, decision="allow"):
    """Posts Allow or Deny as the consent page's form does, with the page's CSRF token."""
    details = body(client.get(CONSENT + request_id))
    data = {"csrf_token": details["csrf_token"], "decision": decision}
    return client.post(CONSENT + request_id, data=data)


def get_code(client, app, **params) -> str:
    """Signs in up to the app's redirect and returns the one-time code."""
    response = decide(client, request_id_of(authorize(client, app, **params)))
    return query_of(response.headers["Location"])["code"]


def exchange(client, code, **form):
    """Trades a code for tokens; a field set to None is left out."""
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT,
        "client_id": CLAUDE_CODE,
        "code_verifier": VERIFIER,
        **form,
    }
    return client.post(mcp_oauth.TOKEN_PATH, data={k: v for k, v in data.items() if v is not None})


def refresh(client, refresh_token, **form):
    data = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": CLAUDE_CODE,
    }
    return client.post(mcp_oauth.TOKEN_PATH, data={**data, **form})


def get_tokens(client, app, **params) -> dict:
    """A whole sign-in: the token reply (access_token, refresh_token, ...)."""
    return body(exchange(client, get_code(client, app, **params)))
