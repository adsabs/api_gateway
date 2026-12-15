from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlparse

import pytest

from apigateway import extensions
from apigateway.mcp_oauth import (
    GatewayIssuerParameter,
    authorization_server_metadata,
    check_config,
)


class TestGatewayIssuerParameter:
    def test_get_issuer(self, app, monkeypatch):
        # Arrange
        # monkeypatch restores the value after the test (the app fixture is shared by the module)
        monkeypatch.setitem(app.config, "MCP_OAUTH_ISSUER", "https://qa.scixplorer.org/v1")

        # Act
        issuer = GatewayIssuerParameter().get_issuer()

        # Assert
        assert issuer == "https://qa.scixplorer.org/v1"

    def test_redirect_gets_iss_once(self, app, make_app, monkeypatch):
        # Arrange
        # A second app on purpose: the shared oauth2_server must not gain a second iss hook
        make_app()
        monkeypatch.setitem(app.config, "MCP_OAUTH_ISSUER", "https://scixplorer.org/v1")
        response = MagicMock()
        response.location = "http://localhost:53122/callback?code=abc&state=xyz"

        # Act
        # The hook authlib runs after it builds a sign-in redirect
        extensions.oauth2_server.execute_hook("after_create_authorization_response", response)

        # Assert
        query = parse_qs(urlparse(response.location).query)
        assert query["iss"] == ["https://scixplorer.org/v1"]
        # The app's own parameters are kept
        assert query["code"] == ["abc"]
        assert query["state"] == ["xyz"]


class TestAuthorizationServerMetadata:
    def test_document(self, app, monkeypatch):
        # Arrange
        # Not the test config's issuer, so the test also shows every URL comes from config
        monkeypatch.setitem(app.config, "MCP_OAUTH_ISSUER", "https://scixplorer.org/v1")

        # Act
        metadata = authorization_server_metadata()

        # Assert
        # The exact document in the plan (task 1.6), for prod
        assert metadata == {
            "issuer": "https://scixplorer.org/v1",
            "authorization_endpoint": "https://scixplorer.org/v1/oauth/authorize",
            "token_endpoint": "https://scixplorer.org/v1/oauth/token",
            "revocation_endpoint": "https://scixplorer.org/v1/oauth/revoke",
            "revocation_endpoint_auth_methods_supported": ["none"],
            "token_endpoint_auth_methods_supported": ["none"],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": True,
            "authorization_response_iss_parameter_supported": True,
            "scopes_supported": ["mcp:read", "mcp:write"],
        }


class TestCheckConfig:
    GOOD_SCOPES = ["mcp:read", "mcp:write"]

    def check(self, issuer="https://scixplorer.org/v1", scopes=GOOD_SCOPES):
        # Good values by default, so each test changes only the one it is about
        check_config({"MCP_OAUTH_ISSUER": issuer, "MCP_OAUTH_SCOPES_SUPPORTED": scopes})

    @pytest.mark.parametrize(
        "issuer",
        [
            None,  # MCP OAuth off: nothing to check
            "",
            "http://localhost:5000/v1",
            "http://127.0.0.1:5000/v1",
            "https://dev.scixplorer.org/v1",
            "https://qa.scixplorer.org/v1",
            "https://scixplorer.org/v1",
        ],
    )
    def test_good_issuer(self, issuer):
        # Act / Assert: no error
        self.check(issuer=issuer)

    @pytest.mark.parametrize(
        "issuer",
        [
            "https://scixplorer.org/v1/",  # trailing slash: ".../v1//oauth/token"
            "https://scixplorer.org",  # no path: document at a URL no app asks for
            "https://scixplorer.org/v2",
            "scixplorer.org/v1",  # no scheme
            "http://scixplorer.org/v1",  # plain http off localhost
            "https://scixplorer.org/v1?x=1",
            "https://scixplorer.org/v1#x",
            "https:///v1",  # no host
            "https://scixplorer.org/v1\n",  # newline from a manifest
            " https://scixplorer.org/v1",
            "https://scixplorer.org/v1?",  # empty query, still in the published string
            "https://scixplorer.org/v1#",
            "https://u:p@scixplorer.org/v1",
            "HTTPS://scixplorer.org/v1",
            "https://SciXplorer.org/v1",  # scix-mcp's URL.host would lowercase it: no match
            "https://scixplorer.org:443/v1",  # default port written out
            "https://scixplorer.org:/v1",  # empty port
            "https://scixplorer.org:99999/v1",  # port out of range
            ["https://scixplorer.org/v1"],  # not a string
        ],
    )
    def test_bad_issuer(self, issuer):
        # Act / Assert
        with pytest.raises(ValueError, match="MCP_OAUTH_ISSUER"):
            self.check(issuer=issuer)

    @pytest.mark.parametrize(
        "scopes",
        [
            "mcp:read mcp:write",  # what adsmutils keeps for a space-separated env value
            [],
            ["mcp:read mcp:write"],
            ["mcp:read", ""],
            None,
        ],
    )
    def test_bad_scopes(self, scopes):
        # Act / Assert
        with pytest.raises(ValueError, match="MCP_OAUTH_SCOPES_SUPPORTED"):
            self.check(scopes=scopes)

    def test_create_app_stops_on_bad_issuer(self, make_app):
        # Act / Assert
        # The check runs at start-up, so a bad env value stops the pod, not the sign-in
        with pytest.raises(ValueError, match="MCP_OAUTH_ISSUER"):
            make_app(MCP_OAUTH_ISSUER="https://scixplorer.org/v1/")
