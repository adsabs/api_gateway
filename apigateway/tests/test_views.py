from datetime import datetime
from unittest import mock
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from flask_login import current_user, login_user
from marshmallow import ValidationError
from werkzeug.exceptions import Unauthorized

from apigateway import extensions, mcp_oauth, views
from apigateway.cimd import LIMIT_HIT, TRY_AGAIN_LATER, CimdError
from apigateway.email_templates import EmailChangedNotification, VerificationEmail
from apigateway.models import AnonymousUser, EmailChangeRequest, OAuth2Client, User
from apigateway.schemas import bootstrap_response
from apigateway.tests.testhelper_cimd_documents import CLAUDE_CODE
from apigateway.utils import ProxyView


class TestBootstrapView:
    @pytest.fixture
    def bootstrap(self):
        return views.BootstrapView()

    @pytest.fixture
    def authenticated_user(self, app):
        with app.session_scope() as session:
            user = User()
            user.id = 123
            user.active = True
            user.confirmed_at = datetime.utcnow()
            user.email = "test@gmail.com"
            user.password = "Valid_password1"
            user.fs_uniquifier = "test_user"
            session.add(user)
            session.commit()
            yield user

        with app.session_scope() as session:
            session.delete(user)
            session.commit()

    def test_get_authenticated_user(self, app, bootstrap, mock_regular_user, authenticated_user):
        with app.test_request_context(json={}):
            response, status_code = bootstrap.get()

            assert status_code == 200
            assert not bootstrap_response.validate(response)

    def test_get_authenticated_user_with_params(
        self, app, bootstrap, mock_regular_user, authenticated_user
    ):
        req_json = {
            "scope": "test_scope",
            "client_name": "test_client",
            "redirect_uri": "test_uri",
        }
        with app.test_request_context(json=req_json):
            response, status_code = bootstrap.get()
            parsed_response = bootstrap_response.load(response)

            assert status_code == 200
            assert not bootstrap_response.validate(response)
            assert parsed_response.scopes == req_json["scope"].split(" ")

    def test_get_anonymous_user_with_params(self, app, bootstrap, mock_anon_user):
        json = {"scope": "test_scope", "client_name": "test_client", "redirect_uri": "test_uri"}
        with app.test_request_context(json=json):
            with pytest.raises(Unauthorized):
                bootstrap.get()


class TestUserAuthView:
    @pytest.fixture
    def user_auth_view(self):
        return views.UserAuthView()

    @pytest.fixture
    def authenticated_user(self, app):
        with app.session_scope() as session:
            user = User()
            user.id = 123
            user.active = True
            user.confirmed_at = datetime.utcnow()
            user.email = "test@gmail.com"
            user.password = "Valid_password1"
            user.fs_uniquifier = "unique_id"
            session.add(user)
            session.commit()
            yield user

        with app.session_scope() as session:
            session.delete(user)
            session.commit()

    @pytest.fixture
    def unverified_user(self, app):
        with app.session_scope() as session:
            user = User()
            user.id = 123
            user.active = True
            user.email = "test_unverified@gmail.com"
            user.password = "Valid_password1"
            user.fs_uniquifier = "unique_id_unverified"
            app.db.session.add(user)
            app.db.session.commit()
            yield user

        with app.session_scope() as session:
            session.delete(user)
            session.commit()

    def test_post_successful_login(self, app, authenticated_user, user_auth_view):
        with app.test_request_context(
            json={"email": authenticated_user.email, "password": "Valid_password1"}
        ):
            _, status_code = user_auth_view.post()

            assert status_code == 200

    def test_post_invalid_password(self, app, authenticated_user, user_auth_view):
        with app.test_request_context(
            json={"email": authenticated_user.email, "password": "invalid_password"}
        ):
            with pytest.raises(Unauthorized):
                user_auth_view.post()

    def test_post_invalid_email(self, app, authenticated_user, user_auth_view):
        with app.test_request_context(
            json={"email": "invalid@gmail.com", "password": "Valid_password1"}
        ):
            with pytest.raises(Unauthorized):
                user_auth_view.post()

    def test_post_unverified_account(self, app, unverified_user, user_auth_view):
        with app.test_request_context(
            json={"email": unverified_user.email, "password": "Valid_password1"}
        ):
            with pytest.raises(Unauthorized):
                user_auth_view.post()


class TestProxyView:
    @pytest.fixture(scope="function")
    def mock_session(self):
        with patch("requests.Session", new_callable=MagicMock) as mock_session:
            mock_session.return_value.get.return_value.status_code = 200
            mock_session.return_value.get.return_value.headers = {
                "test_allowed_header": "value",
                "test_disallowed_header": "value",
            }
            yield mock_session

    @pytest.fixture(scope="module")
    def proxy_view(self):
        return ProxyView.as_view(
            "proxy_view", deploy_path="/proxy", remote_base_url="http://remote.com"
        )

    @pytest.fixture(scope="module", autouse=True)
    def register_proxy_view(self, app, proxy_view):
        app.add_url_rule("/proxy", view_func=proxy_view, methods=["GET", "POST"])

    @pytest.fixture
    def client(self, app):
        return app.test_client()

    def test_proxy_request_get(self, client, mock_session, mock_redis_service):
        response = client.get("/proxy")
        assert response.status_code == 200
        assert mock_session.return_value.get.call_count == 1

    def test_proxy_request_connection_error(self, client, mock_session, mock_redis_service):
        mock_session.return_value.get.side_effect = requests.exceptions.ConnectionError
        response = client.get("/proxy")
        assert response.data == b"504 Gateway Timeout"
        assert response.status_code == 504

    def test_proxy_request_timeout(self, client, mock_session, mock_redis_service):
        mock_session.return_value.get.side_effect = requests.exceptions.Timeout
        response = client.get("/proxy")
        assert response.data == b"504 Gateway Timeout"
        assert response.status_code == 504

    def test_allowed_headers(self, app, client, mock_session, mock_redis_service):
        response = client.get("/proxy")
        assert "test_allowed_header" in list(response.headers.keys())

    def test_disallowed_headers(self, app, client, mock_session, mock_redis_service):
        response = client.get("/proxy")
        assert "test_disallowed_header" not in list(response.headers.keys())


class TestOAuthReplyHeaders:
    OAUTH_HEADERS = {
        "Location": "https://app.example/cb",
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
    }

    def _client(self, make_app):
        app = make_app()

        def reply():
            return extensions.oauth2_server.handle_response(
                200, {}, {**self.OAUTH_HEADERS, "X-Other": "1"}
            )

        app.add_url_rule("/oauth/probe", "oauth_probe", reply)
        app.add_url_rule("/probe", "probe", reply)
        return app.test_client()

    def test_oauth_path_keeps_oauth_headers(self, make_app):
        response = self._client(make_app).get("/oauth/probe")
        for name, value in self.OAUTH_HEADERS.items():
            assert response.headers[name] == value
        assert "X-Other" not in response.headers

    def test_filter_unchanged_elsewhere(self, make_app):
        response = self._client(make_app).get("/probe")
        assert not set(self.OAUTH_HEADERS) & set(response.headers.keys())


class TestCSRFView:
    @pytest.fixture
    def csrf_view(self):
        return views.CSRFView()

    def test_get_csrf_token(self, app, csrf_view):
        with app.test_request_context():
            data, status_code = csrf_view.get()
            assert status_code == 200
            assert "csrf" in data


class TestAuthorizationServerMetadataView:
    @pytest.fixture
    def client(self, make_app):
        # Own app: the shared one only allows a test header, so Content-Type would be removed
        return make_app().test_client()

    def test_get(self, client):
        # An app's web page on another site reads the document
        response = client.get(
            mcp_oauth.AUTHORIZATION_SERVER_METADATA_PATH, headers={"Origin": "https://claude.ai"}
        )

        assert response.status_code == 200
        assert response.get_json()["issuer"] == "http://localhost:5000/v1"
        # Any origin may read it, and no cookies are involved
        assert response.headers["Access-Control-Allow-Origin"] == "*"
        assert "Access-Control-Allow-Credentials" not in response.headers

    def test_get_issuer_not_set(self, make_app):
        # No issuer = MCP OAuth off (prod until the release): nothing is published
        client = make_app(MCP_OAUTH_ISSUER=None).test_client()

        response = client.get(mcp_oauth.AUTHORIZATION_SERVER_METADATA_PATH)

        assert response.status_code == 404

    def test_options_allows_mcp_header(self, client):
        # A browser app asks first whether it may send MCP-Protocol-Version
        headers = {
            "Origin": "https://claude.ai",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "mcp-protocol-version",
        }

        response = client.options(mcp_oauth.AUTHORIZATION_SERVER_METADATA_PATH, headers=headers)

        assert response.headers["Access-Control-Allow-Origin"] == "*"
        assert "mcp-protocol-version" in response.headers["Access-Control-Allow-Headers"].lower()


class TestOAuthProtectedView:
    @pytest.fixture
    def oauth_protected_view(self):
        return views.OAuthProtectedView()

    def test_get(self, app, oauth_protected_view, mock_regular_user, mock_current_token):
        with app.test_request_context():
            mock_current_token.user = mock_regular_user
            data, status_code = oauth_protected_view.get()
            assert status_code == 200
            assert data["oauth"] == mock_regular_user.email


class TestUserManagementView:
    @pytest.fixture
    def user_management_view(self):
        return views.UserManagementView()

    @pytest.fixture
    def new_user_data(self):
        return {
            "given_name": "Test",
            "family_name": "User",
            "email": "testuser@gmail.com",
            "password1": "test_passwordU1",
            "password2": "test_passwordU1",
        }

    @pytest.fixture
    def authenticated_user(self, app):
        with app.session_scope() as session:
            user = User()
            user.id = 123
            user.active = True
            user.confirmed_at = datetime.utcnow()
            user.email = "test@gmail.com"
            user.password = "Valid_password1"
            user.fs_uniquifier = "unique_id"
            session.add(user)
            session.commit()
            yield user

        with app.session_scope() as session:
            session.delete(user)
            session.commit()

    def test_post_new_user(self, app, user_management_view, new_user_data):
        with app.test_request_context(json=new_user_data):
            _, status_code = user_management_view.post()
            assert status_code == 200

    def test_post_new_user_invalid_data(self, app, user_management_view, new_user_data):
        new_user_data["email"] = "invalid_email"
        with app.test_request_context(json=new_user_data):
            with pytest.raises(ValidationError):
                user_management_view.post()

    def test_post_new_user_disposable_email(self, app, user_management_view, new_user_data):
        new_user_data["email"] = "test@0-mail.com"
        with app.test_request_context(json=new_user_data):
            _, status_code = user_management_view.post()
            assert status_code == 400

    def test_post_new_user_disposable_email_from_ads_blocklist(self, app, user_management_view, new_user_data):
        new_user_data["email"] = "test@blobapps.com"
        with app.test_request_context(json=new_user_data):
            _, status_code = user_management_view.post()
            assert status_code == 400

    def test_post_existing_user(self, app, user_management_view, authenticated_user):
        existing_user = {
            "given_name": "Test",
            "family_name": "User",
            "password1": "test_passwordU1",
            "password2": "test_passwordU1",
            "email": authenticated_user.email,
        }

        with app.test_request_context(json=existing_user):
            response, status_code = user_management_view.post()
            assert status_code == 200
            assert "error" not in response

    def test_delete_user(self, app, user_management_view, authenticated_user):
        with app.test_request_context():
            login_user(authenticated_user)
            response, status_code = user_management_view.delete()
            assert status_code == 200
            assert response["message"] == "success"


class TestLogoutView:
    @pytest.fixture
    def logout_view(self):
        return views.LogoutView()

    @pytest.fixture
    def authenticated_user(self, app):
        with app.session_scope() as session:
            user = User()
            user.id = 123
            user.active = True
            user.confirmed_at = datetime.utcnow()
            user.email = "test@gmail.com"
            user.password = "Valid_password1"
            user.fs_uniquifier = "unique_id"
            session.add(user)
            session.commit()
            yield user

        with app.session_scope() as session:
            session.delete(user)
            session.commit()

    def test_post_logout(self, app, logout_view, authenticated_user):
        with app.test_request_context():
            login_user(authenticated_user)
            _, status_code = logout_view.post()
            assert status_code == 200
            assert isinstance(current_user._get_current_object(), AnonymousUser)


class TestChangePasswordView:
    @pytest.fixture
    def change_password_view(self):
        return views.ChangePasswordView()

    @pytest.fixture
    def authenticated_user(self, app):
        with app.session_scope() as session:
            user = User()
            user.id = 123
            user.active = True
            user.confirmed_at = datetime.utcnow()
            user.email = "test@gmail.com"
            user.password = "Valid_password1"
            user.fs_uniquifier = "unique_id"
            session.add(user)
            session.commit()
            yield user

        with app.session_scope() as session:
            session.delete(user)
            session.commit()

    def test_post_change_password(self, app, change_password_view, authenticated_user):
        with app.test_request_context(
            json={
                "old_password": "Valid_password1",
                "new_password1": "New_valid_password1",
                "new_password2": "New_valid_password1",
            }
        ):
            login_user(authenticated_user)
            response, status_code = change_password_view.post()
            assert status_code == 200
            assert response["message"] == "success"

    def test_post_change_password_invalid_new_password(
        self, app, change_password_view, authenticated_user
    ):
        with app.test_request_context(
            json={
                "old_password": "Valid_password1",
                "new_password1": "invalid_password",
                "new_password2": "invalid_password",
            }
        ):
            login_user(authenticated_user)
            with pytest.raises(ValidationError):
                change_password_view.post()

    def test_post_change_password_not_matching_password(
        self, app, change_password_view, authenticated_user
    ):
        with app.test_request_context(
            json={
                "old_password": "Valid_password1",
                "new_password1": "Valid_password12",
                "new_password2": "Valid_password22",
            }
        ):
            login_user(authenticated_user)
            with pytest.raises(ValidationError):
                change_password_view.post()

    def test_post_change_password_invalid_old_password(
        self, app, change_password_view, authenticated_user
    ):
        with app.test_request_context(
            json={
                "old_password": "invalid_password",
                "new_password1": "New_valid_password1",
                "new_password2": "New_valid_password1",
            }
        ):
            login_user(authenticated_user)
            response, status_code = change_password_view.post()
            assert status_code == 401
            assert "error" in response


class TestChangeEmailView:
    @pytest.fixture
    def change_email_view(self):
        return views.ChangeEmailView()

    @pytest.fixture
    def authenticated_user(self, app):
        with app.session_scope() as session:
            user = User()
            user.id = 123
            user.active = True
            user.confirmed_at = datetime.utcnow()
            user.email = "test@gmail.com"
            user.password = "Valid_password1"
            user.fs_uniquifier = "unique_id"
            session.add(user)
            session.commit()
            yield user

        with app.session_scope() as session:
            session.delete(user)
            session.commit()

    @pytest.fixture
    def send_email_mock(self):
        with mock.patch("apigateway.views.send_email") as _mock:
            yield _mock

    def test_post_change_email(self, app, change_email_view, authenticated_user, send_email_mock):
        old_email = authenticated_user.email
        with app.test_request_context(
            json={"password": "Valid_password1", "email": "new_email@gmail.com"},
        ):
            login_user(authenticated_user)
            _, status_code = change_email_view.post()
            assert status_code == 200
            send_email_mock.assert_any_call(
                app.config["MAIL_DEFAULT_SENDER"],
                "new_email@gmail.com",
                VerificationEmail,
                verification_url=mock.ANY,
                ui_env="ADS",
                ui_url="https://ui.adsabs.harvard.edu",
            )
            send_email_mock.assert_any_call(
                app.config["MAIL_DEFAULT_SENDER"], old_email, EmailChangedNotification, ui_env=mock.ANY, ui_url=mock.ANY,
            )

    def test_post_change_email_scix(self, app, change_email_view, authenticated_user, send_email_mock):
        old_email = authenticated_user.email
        with app.test_request_context(
            json={"password": "Valid_password1", "email": "new_email@gmail.com"},
            headers={"Host":"https://scixplorer.org"}
        ):
            login_user(authenticated_user)
            _, status_code = change_email_view.post()
            assert status_code == 200
            send_email_mock.assert_any_call(
                app.config["MAIL_DEFAULT_SENDER"],
                "new_email@gmail.com",
                VerificationEmail,
                verification_url=mock.ANY,
                ui_env="SciX",
                ui_url="https://scixplorer.org",
            )
            send_email_mock.assert_any_call(
                app.config["MAIL_DEFAULT_SENDER"], old_email, EmailChangedNotification, ui_env=mock.ANY, ui_url=mock.ANY,
            )

    def test_post_change_email_incorrect_password(
        self, app, change_email_view, authenticated_user
    ):
        with app.test_request_context(
            json={"password": "Incorrect_password1", "email": "new_email@gmail.com"}
        ):
            login_user(authenticated_user)
            response, status_code = change_email_view.post()
            assert status_code == 401
            assert response["error"] == "the provided password is incorrect"

    def test_post_change_email_invalid_email(self, app, change_email_view, authenticated_user):
        with app.test_request_context(
            json={"password": "Valid_password1", "email": "invalid_email"}
        ):
            login_user(authenticated_user)
            with pytest.raises(ValidationError):
                change_email_view.post()

    def test_post_change_email_existing_email(self, app, change_email_view, authenticated_user):
        with app.test_request_context(
            json={"password": "Valid_password1", "email": authenticated_user.email}
        ):
            login_user(authenticated_user)
            _, status_code = change_email_view.post()
            assert status_code == 403


class TestVerifyEmailView:
    @pytest.fixture
    def verify_email_view(self):
        return views.VerifyEmailView()

    @pytest.fixture
    def authenticated_user(self, app):
        with app.session_scope() as session:
            user = User()
            user.id = 123
            user.active = True
            user.confirmed_at = datetime.utcnow()
            user.email = "test@gmail.com"
            user.password = "Valid_password1"
            user.fs_uniquifier = "unique_id"
            session.add(user)
            session.commit()
            yield user

        with app.session_scope() as session:
            session.delete(user)
            session.commit()

    @pytest.fixture
    def email_change_request(self, app, authenticated_user):
        with app.session_scope() as session:
            request = EmailChangeRequest()
            request.user_id = authenticated_user.id
            request.new_email = "new_email@gmail.com"
            session.add(request)
            session.commit()
            yield request

        with app.session_scope() as session:
            session.delete(request)
            session.commit()

    def test_get_valid_token(
        self, app, verify_email_view, authenticated_user, email_change_request
    ):
        with app.test_request_context():
            email_change_request.token = app.security_service.generate_email_token()
            login_user(authenticated_user)
            response, status_code = verify_email_view.get(email_change_request.token)
            assert status_code == 200
            assert response["message"] == "success"

    def test_get_no_associated_token(self, app, verify_email_view, authenticated_user):
        with app.test_request_context():
            login_user(authenticated_user)
            _, status_code = verify_email_view.get(app.security_service.generate_email_token())
            assert status_code == 200

    def test_get_invalid_token(self, app, verify_email_view, authenticated_user):
        with app.test_request_context():
            login_user(authenticated_user)
            with pytest.raises(ValueError, match="unknown verification token"):
                verify_email_view.get("invalid_token")


class TestAuthorizeView:
    REDIRECT = "http://localhost:53122/callback"

    # These tests send requests, so they run on an app of their own (conftest class_app).
    # This `app` replaces the module's inside the class, also for test_db, cimd_service and
    # the other fixtures that take `app`.
    @pytest.fixture(scope="class")
    def app(self, class_app):
        return class_app

    @pytest.fixture
    def client(self, app, fake_downloads, fresh_session):
        # Signed out, with no rows remembered from an earlier test (fresh_session)
        return app.test_client()

    def authorize(self, client, **params):
        # A parameter set to None is left out of the request
        query = {"client_id": CLAUDE_CODE, "redirect_uri": self.REDIRECT, "response_type": "code"}
        query.update(params)
        query = {name: value for name, value in query.items() if value is not None}
        return client.get(mcp_oauth.AUTHORIZE_PATH, query_string=query)

    def error_code(self, response):
        location = urlsplit(response.headers["Location"])
        assert (location.scheme, location.netloc) == ("http", "localhost:5000")
        assert location.path == "/user/account/oauth-error"
        query = parse_qs(location.query)
        # Only the fixed code, never free text and never the app's redirect_uri
        assert list(query) == ["error"]
        return query["error"][0]

    def test_signed_in_passes_phase_2_checks(self, client, fake_downloads, mock_regular_user):
        response = self.authorize(client)

        # Phase 3 checks next: with no PKCE the error goes back to the app (test_mcp_consent.py)
        assert response.status_code == 302
        assert response.headers["Location"].startswith(self.REDIRECT + "?error=invalid_request")
        assert response.headers["Cache-Control"] == "no-store"
        assert fake_downloads.calls == [CLAUDE_CODE]
        # The download counts against the signed-in user's own limit
        assert fake_downloads.users == [mock_regular_user.get_id()]
        stored = OAuth2Client.query.filter_by(client_id=CLAUDE_CODE).one()
        assert stored.allowlist_key == "claude-code" and stored.user_id is None

    @pytest.mark.parametrize("user", [None, "mock_anon_user"])
    def test_signed_out_goes_to_login_without_download(
        self, request, client, fake_downloads, user
    ):
        if user:
            request.getfixturevalue(user)  # the website's anonymous bootstrap user

        response = self.authorize(client, state="a&b=c", scope="mcp:read")

        assert response.status_code == 302
        assert response.headers["Cache-Control"] == "no-store"
        location = urlsplit(response.headers["Location"])
        assert (location.netloc, location.path) == ("localhost:5000", "/user/account/login")
        next_path = parse_qs(location.query)["next"][0]
        # Back to this same request on our own sign-in path, every parameter intact
        assert next_path.startswith("/v1/oauth/authorize?")
        assert parse_qs(urlsplit(next_path).query) == {
            "client_id": [CLAUDE_CODE],
            "redirect_uri": [self.REDIRECT],
            "response_type": ["code"],
            "state": ["a&b=c"],
            "scope": ["mcp:read"],
        }
        # Card 2.5f: nothing is downloaded or stored for a user who is not signed in
        assert fake_downloads.calls == []
        assert OAuth2Client.query.count() == 0

    @pytest.mark.parametrize(
        "params, code",
        [
            # The URL rules are in test_cimd.py; here one per error code, and a missing one
            ({"client_id": CLAUDE_CODE.replace("https:", "http:")}, "invalid_client_id"),
            ({"client_id": None}, "invalid_client_id"),
            ({"client_id": "https://claude.ai/oauth/other"}, "app_not_allowed"),
            ({"redirect_uri": None}, "invalid_redirect_uri"),
            # Given twice: which one counts would be unclear
            ({"client_id": [CLAUDE_CODE, CLAUDE_CODE]}, "invalid_client_id"),
            ({"redirect_uri": [REDIRECT, REDIRECT]}, "invalid_redirect_uri"),
        ],
    )
    def test_bad_request_refused_before_login(self, client, fake_downloads, params, code):
        # Signed out on purpose: a bad request fails first, without asking for a login
        response = self.authorize(client, **params)

        assert response.status_code == 302
        assert self.error_code(response) == code
        assert self.REDIRECT not in response.headers["Location"]
        assert fake_downloads.calls == []

    def test_off_answers_404(self, make_app):
        # No issuer = MCP OAuth off (prod until the release): the route does not exist
        client = make_app(MCP_OAUTH_ISSUER=None).test_client()

        response = self.authorize(client)

        assert response.status_code == 404

    def test_download_failure(self, client, fake_downloads, mock_regular_user):
        fake_downloads.fail = CimdError(TRY_AGAIN_LATER, "fetch limit: test", kind=LIMIT_HIT)

        response = self.authorize(client)

        assert self.error_code(response) == "try_again_later"
        assert OAuth2Client.query.count() == 0
