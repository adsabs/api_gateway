import logging
import os
import time
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import pytest
from flask import g
from sqlalchemy import text

from apigateway import extensions
from apigateway.app import create_app
from apigateway.cimd import FetchedDocument
from apigateway.models import User, base_model
from apigateway.tests.testhelper_cimd_documents import real_document


@contextmanager
def running_test_app(name: str):
    """The test app, inside its app context. Shared by the module and the class app fixtures."""
    app = create_app(
        **{
            # GATEWAY_TEST_DATABASE_URI runs the module tests on Postgres (the MCP OAuth
            # row tests use it: SQLite does not behave like prod for upserts and indexes)
            "SQLALCHEMY_DATABASE_URI": os.environ.get(
                "GATEWAY_TEST_DATABASE_URI", "sqlite:///:memory:"
            ),
            "SQLALCHEMY_ECHO": False,
            "TESTING": True,
            "DEBUG": True,
            "PROPAGATE_EXCEPTIONS": True,
            "TRAP_BAD_REQUEST_ERRORS": True,
            "PRESERVE_CONTEXT_ON_EXCEPTION": False,
            "PROXY_SERVICE_WEBSERVICES": {},
            "BOOTSTRAP_TOKEN_EXPIRES": 3600,
            "PROXY_SERVICE_ALLOWED_HEADERS": ["test_allowed_header"],
            "LIMITER_SERVICE_SCALING_COST_ENABLED": False,
            # MCP OAuth on, as in local dev (config.py leaves it off by default)
            "MCP_OAUTH_ISSUER": "http://localhost:5000/v1",
        },
        name=name,
    )

    with app.app_context():
        if app.db.engine.dialect.name == "postgresql":
            # The user table's email is CIText; a new Postgres database lacks the extension
            with app.db.engine.begin() as connection:
                connection.execute(text("CREATE EXTENSION IF NOT EXISTS citext"))
        yield app


@pytest.fixture(scope="module", autouse=True)
def app(request):
    with running_test_app(request.node.name) as app:
        yield app


@pytest.fixture(scope="class")
def class_app(request):
    # An app for one test class. A class that sends requests uses it as its `app`: Flask
    # refuses add_url_rule on an app that has handled a request, and TestProxyView adds a
    # route to the module app, so requests sent there first would break that class.
    with running_test_app(request.node.name) as app:
        yield app


@pytest.fixture()
def make_app():
    # Builds a fresh app for tests that need their own settings (the app fixture above is
    # shared by the module). Minimal base on purpose: e.g. TRAP_BAD_REQUEST_ERRORS would
    # turn the CSRF 400 into an exception.
    def _make_app(**overrides):
        settings = {
            "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            "PROXY_SERVICE_WEBSERVICES": {},
            # MCP OAuth on, as in local dev; pass MCP_OAUTH_ISSUER=None to test it off
            "MCP_OAUTH_ISSUER": "http://localhost:5000/v1",
        }
        settings.update(overrides)
        return create_app(**settings)

    return _make_app


@pytest.fixture(autouse=True)
def test_db(app):
    base_model.metadata.create_all(bind=app.db.engine)
    yield
    base_model.metadata.drop_all(bind=app.db.engine)


@pytest.fixture()
def mock_anon_user():
    with patch("flask_login.utils._get_user") as mock_user:
        user = MagicMock()
        user.get_id.return_value = "test_anon_user"
        user.id = 456
        user.is_anonymous_bootstrap_user = True
        user.ratelimit_quota = -1
        user.allowed_scopes = ["test_scope"]
        mock_user.return_value = user
        yield user


@pytest.fixture()
def mock_regular_user():
    with patch("flask_login.utils._get_user") as mock_user:
        user = MagicMock()
        user.get_id.return_value = "test_user"
        user.id = 123
        user.email = "test@gmail.com"
        user.is_anonymous_bootstrap_user = False
        user.ratelimit_quota = 3
        user.allowed_scopes = ["test_scope"]
        mock_user.return_value = user
        yield user


@pytest.fixture
def mock_client():
    client = MagicMock()
    client.ratelimit_multiplier = 3.0
    client.individual_ratelimit_multipliers = {}
    return client


@pytest.fixture
def mock_current_token(mock_client):
    # Store the original value
    original_token = g.get("authlib_server_oauth2_token")

    # Set the mock value
    mock_instance = MagicMock()
    mock_instance.client = mock_client
    g.authlib_server_oauth2_token = mock_instance

    yield mock_instance

    # Restore the original value
    g.authlib_server_oauth2_token = original_token


@pytest.fixture
def mock_requests(monkeypatch):
    def _mock_request(method):
        mock_method = MagicMock()
        monkeypatch.setattr(f"requests.{method}", mock_method)
        return mock_method

    return _mock_request


@pytest.fixture
def mock_cache_service(monkeypatch):
    mock_cache = MagicMock()
    monkeypatch.setattr("apigateway.extensions.cache_service", mock_cache)
    return mock_cache


@pytest.fixture
def mock_limiter_service(monkeypatch):
    mock_limiter = MagicMock()
    monkeypatch.setattr("apigateway.extensions.limiter_service", mock_limiter)
    return mock_limiter


@pytest.fixture
def mock_auth_service(monkeypatch):
    mock_auth = MagicMock()
    monkeypatch.setattr("apigateway.extensions.auth_service", mock_auth)
    return mock_auth


@pytest.fixture
def mock_proxy_service(monkeypatch):
    mock_proxy = MagicMock()
    monkeypatch.setattr("apigateway.extensions.proxy_service", mock_proxy)
    return mock_proxy


@pytest.fixture
def mock_security_service(monkeypatch):
    mock_security = MagicMock()
    monkeypatch.setattr("apigateway.extensions.security_service", mock_security)
    return mock_security


@pytest.fixture
def mock_redis_service(monkeypatch):
    mock_redis = MagicMock()
    monkeypatch.setattr("apigateway.extensions.redis_service", mock_redis)
    return mock_redis


@pytest.fixture
def mock_storage_service(monkeypatch):
    mock_storage = MagicMock()
    monkeypatch.setattr("apigateway.extensions.storage_service", mock_storage)
    return mock_storage


@pytest.fixture
def mock_csrf_extension(monkeypatch):
    mock_csrf = MagicMock()
    monkeypatch.setattr("apigateway.extensions.csrf", mock_csrf)
    return mock_csrf


@pytest.fixture
def mock_add_url_rule(app):
    with patch.object(app, "add_url_rule", new_callable=MagicMock) as mock_add_url_rule:
        yield mock_add_url_rule


@pytest.fixture
def mock_proxy_view():
    with patch("flask.views.View.as_view", return_value=MagicMock()) as mock_view:
        yield mock_view


@pytest.fixture()
def mock_add_arguments():
    with patch("argparse.ArgumentParser.parse_args") as mock_args:
        mock_args.return_value.user_email = "test@gmail.com"
        mock_args.return_value.description = "Test Description"
        mock_args.return_value.name = "Test OAuth Client"
        mock_args.return_value.create_user = False
        mock_args.return_value.scopes = ["user", "api"]
        mock_args.return_value.is_personal = False
        yield mock_args


@pytest.fixture()
def mock_simple_token():
    mock_token = MagicMock()
    mock_token.access_token = "access_token"
    mock_token.refresh_token = "refresh_token"
    mock_token.scope = "user api"
    return mock_token


@pytest.fixture()
def cimd_service(app):
    # The CIMD service bound to this module's app. Other tests build apps of their own
    # (make_app), and each one re-binds the shared service, e.g. to an app with MCP OAuth off.
    extensions.client_metadata_service.init_app(app)
    return extensions.client_metadata_service


@pytest.fixture()
def fake_downloads(cimd_service, monkeypatch):
    # Replaces the download: returns the real stored document for each app URL, or raises
    # what the test puts in `fail`. Records each URL asked for.
    class FakeDownloads:
        calls = []
        users = []
        fail = None
        documents = {}

        @classmethod
        def fetch(cls, client_id, host, user_key):
            cls.calls.append(client_id)
            cls.users.append(user_key)
            if cls.fail is not None:
                raise cls.fail
            document = cls.documents.get(client_id) or real_document(client_id)
            return FetchedDocument(document=document, fetched_at=int(time.time()))

    monkeypatch.setattr(cimd_service, "fetch_document", FakeDownloads.fetch)
    return FakeDownloads


@pytest.fixture()
def fresh_session():
    """Before and after the test: no rows remembered by the session, and nobody signed in.

    The module's app context stays open, so its database session and Flask-Login's user
    (kept in g) live on between tests. Each test gets new tables (test_db), so a remembered
    row id would come back for a new row; on Postgres the open read transaction would also
    make the next DROP TABLE wait forever.
    """
    extensions.db.session.remove()
    g.pop("_login_user", None)
    yield extensions.db.session
    extensions.db.session.remove()
    g.pop("_login_user", None)


@pytest.fixture()
def listen(caplog):
    """Makes caplog record what a service writes to the app's log; returns the service.

    The app's logger does not pass records up to the root logger (adsmutils sets
    propagate = False), so caplog listens on the service's logger directly.
    """
    loggers = []

    def _listen(service):
        loggers.append(logging.getLogger(service._logger.name))
        loggers[-1].addHandler(caplog.handler)
        return service

    yield _listen
    for service_logger in loggers:
        service_logger.removeHandler(caplog.handler)


@pytest.fixture()
def users():
    # Alice and Bob, two signed-up users, for the MCP OAuth phase 3 tests
    alice = User(email="alice@example.org", fs_uniquifier="alice", active=True)
    bob = User(email="bob@example.org", fs_uniquifier="bob", active=True)
    extensions.db.session.add_all([alice, bob])
    extensions.db.session.commit()
    return alice, bob


@pytest.fixture()
def signed_in(users):
    """Alice signed in, as a real user row. A test switches with `signed_in.return_value`."""
    with patch("flask_login.utils._get_user") as get_user:
        get_user.return_value = users[0]
        yield get_user
