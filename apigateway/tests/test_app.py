import pytest
from flask import jsonify, request
from werkzeug.test import Client

from apigateway import extensions
from apigateway.app import create_wsgi_application
from apigateway.mcp_oauth import AUTHORIZATION_SERVER_METADATA_PATH


class TestProxyFix:
    @pytest.fixture
    def client(self, make_app):
        # A fresh app with a route that echoes what the gateway thinks the request looks like
        app = make_app()

        @app.route("/test-request-info")
        def request_info():
            return jsonify(
                scheme=request.scheme,
                url=request.url,
                host=request.host,
                remote_addr=request.remote_addr,
            )

        return app.test_client()

    def test_forwarded_proto_https(self, client):
        # Arrange
        # What ingress-nginx sends: TLS ended at the load balancer
        headers = {"X-Forwarded-Proto": "https"}

        # Act
        info = client.get("/test-request-info", headers=headers).get_json()

        # Assert
        assert info["scheme"] == "https"
        assert info["url"].startswith("https://")

    def test_no_forwarded_proto(self, client):
        # Act
        info = client.get("/test-request-info").get_json()

        # Assert
        # A direct call with no proxy in between (e.g. inside the cluster) stays http
        assert info["scheme"] == "http"

    def test_other_forwarded_headers_ignored(self, client):
        # Arrange
        # IP, host and port must stay as today, so rate limits and cookies do not change
        headers = {
            "X-Forwarded-For": "203.0.113.7",
            "X-Forwarded-Host": "evil.example",
            "X-Forwarded-Port": "8443",
        }

        # Act
        info = client.get("/test-request-info", headers=headers).get_json()

        # Assert
        assert info["remote_addr"] == "127.0.0.1"
        assert info["host"] == "localhost"


class TestCsrfBehindProxy:
    @pytest.fixture
    def client(self, make_app):
        # CSRF on (tests turn it off by default), plus a POST route it protects
        app = make_app(WTF_CSRF_ENABLED=True)

        # Under /v1: the session cookie (it holds the CSRF secret) has path /v1, as in prod
        @app.route("/v1/test-post", methods=["POST"])
        def test_post():
            return "ok"

        return app.test_client()

    @pytest.mark.parametrize(
        "referer",
        [None, "https://ui.adsabs.harvard.edu/"],
        ids=["no-referer", "other-host-referer"],
    )
    def test_https_post_needs_no_same_host_referer(self, client, referer):
        # Arrange
        # Same as before ProxyFix: a valid token is enough, the Referer is not checked
        token = client.get("/accounts/csrf").get_json()["csrf"]
        headers = {"X-Forwarded-Proto": "https", "X-CSRFToken": token}
        if referer:
            headers["Referer"] = referer

        # Act
        response = client.post("/v1/test-post", headers=headers)

        # Assert
        assert response.status_code == 200

    def test_https_post_without_token_still_rejected(self, client):
        # Arrange
        # The token check itself must stay on
        headers = {"X-Forwarded-Proto": "https"}

        # Act
        response = client.post("/v1/test-post", headers=headers)

        # Assert
        assert response.status_code == 400


class TestCreateWsgiApplication:
    @pytest.fixture
    def client(self, make_app):
        # What gunicorn serves in prod: the app mounted at /v1, plus the metadata path
        return Client(create_wsgi_application(make_app()))

    def test_metadata_at_site_root(self, client):
        # Act
        response = client.get(AUTHORIZATION_SERVER_METADATA_PATH)

        # Assert
        # Routing only: the document and its CORS are tested in test_views.py
        assert response.status_code == 200
        # An empty cookie here would replace the user's real /v1 session cookie
        assert response.headers.getlist("Set-Cookie") == []

    def test_metadata_does_not_echo_session_with_root_cookie_path(self, make_app):
        # Arrange
        # Live cookies use Path=/, so the browser sends the session to the metadata path too
        client = Client(create_wsgi_application(make_app(SESSION_COOKIE_PATH="/")))
        client.get("/v1/accounts/status")

        # Act
        response = client.get(AUTHORIZATION_SERVER_METADATA_PATH)

        # Assert
        # The user's session is not sent back in a reply any site can read
        assert response.headers.getlist("Set-Cookie") == []

    def test_v1_unchanged(self, client):
        # Act
        response = client.get("/v1/accounts/status")

        # Assert
        assert response.status_code == 200
        # Only the metadata path skips the session cookie
        assert any(c.startswith("session=") for c in response.headers.getlist("Set-Cookie"))

    @pytest.mark.parametrize(
        "path",
        [
            "/accounts/status",
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-authorization-server/v1/accounts/status",
            # The document lives at the site root only, not also under /v1
            "/v1" + AUTHORIZATION_SERVER_METADATA_PATH,
        ],
    )
    def test_other_paths_404(self, client, path):
        # Act
        response = client.get(path)

        # Assert
        # Only the exact metadata path is new at the root; the app is not exposed there
        assert response.status_code == 404


class TestCors:
    @pytest.fixture
    def client(self, make_app):
        return make_app().test_client()

    def test_listed_origin_unchanged(self, client):
        # Arrange
        # The website's origins keep cookies and their own origin, as before MCP OAuth
        headers = {"Origin": "http://localhost:8000"}

        # Act
        response = client.get("/accounts/status", headers=headers)

        # Assert
        assert response.headers["Access-Control-Allow-Origin"] == "http://localhost:8000"
        assert response.headers["Access-Control-Allow-Credentials"] == "true"

    def test_other_origin_still_refused(self, client):
        # Arrange
        # Only the metadata path is open to any origin
        headers = {"Origin": "https://claude.ai"}

        # Act
        response = client.get("/accounts/status", headers=headers)

        # Assert
        assert "Access-Control-Allow-Origin" not in response.headers


class TestSharedRedisService:
    @pytest.mark.parametrize("issuer", ["http://localhost:5000/v1", None])
    def test_cimd_client_does_not_replace_shared_redis(self, make_app, issuer):
        # Arrange
        # MCP OAuth's own Redis client (short timeout) must not take the shared name

        # Act
        app = make_app(MCP_OAUTH_ISSUER=issuer)

        # Assert
        assert app.redis_service is extensions.redis_service
        assert app.extensions["redis_service"] is extensions.redis_service
