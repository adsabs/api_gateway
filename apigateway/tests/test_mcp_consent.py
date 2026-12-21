"""MCP OAuth phase 3: /authorize checks, the consent request, Allow and Deny (3.3, 3.4, 3.6)."""

import time
from urllib.parse import urlsplit

import pytest

from apigateway import cimd, extensions
from apigateway.models import (
    AnonymousUser,
    McpConsentRequest,
    McpGrant,
    OAuth2Code,
    base_model,
)
from apigateway.tests.testhelper_cimd_documents import CLAUDE_CODE
from apigateway.tests.testhelper_mcp_flow import (
    CONSENT,
    ISSUER,
    REDIRECT,
    McpFlowTests,
    authorize,
    body,
    decide,
    get_code,
    query_of,
    request_id_of,
)


def assert_error_page(response, code):
    # A refusal the app is not told about: the website's error page with a fixed code
    assert response.status_code == 302
    location = response.headers["Location"]
    assert urlsplit(location).path == "/user/account/oauth-error"
    assert query_of(location) == {"error": code}


class TestAuthorizeChecks(McpFlowTests):
    def test_good_request_goes_to_the_consent_page(self, client, app):
        # Act
        response = authorize(client, app)

        # Assert
        assert response.status_code == 302
        assert response.headers["Cache-Control"] == "no-store"
        location = urlsplit(response.headers["Location"])
        assert (location.netloc, location.path) == (
            "localhost:5000",
            "/user/account/oauth-consent",
        )
        # Card 3.4e: stored under a random id, for Alice only, for 10 minutes
        stored = McpConsentRequest.query.one()
        assert query_of(response.headers["Location"]) == {"request": stored.id}
        assert len(stored.id) >= 43 and stored.user_id == "alice"
        assert 590 < stored.expires_at - time.time() <= 600
        assert stored.params["client_id"] == CLAUDE_CODE and stored.params["state"] == "xyz"

    @pytest.mark.parametrize(
        "params, error",
        [
            # Card 3.3a: authlib alone lets a request with no code_challenge pass
            ({"code_challenge": None, "code_challenge_method": None}, "invalid_request"),
            ({"code_challenge": None}, "invalid_request"),
            ({"code_challenge_method": None}, "invalid_request"),
            ({"code_challenge_method": "plain"}, "invalid_request"),
            ({"code_challenge": "short"}, "invalid_request"),
            # Card 3.3b
            ({"resource": None}, "invalid_target"),
            ({"resource": "https://mcp.example.org/mcp"}, "invalid_target"),
            ({"resource": ["http://localhost:8000/mcp"] * 2}, "invalid_target"),
            ({"response_type": "token"}, "unsupported_response_type"),
            # Card 3.3c: no known scope left, so no empty consent page and no empty token
            ({"scope": None}, "invalid_scope"),
            ({"scope": "bogus"}, "invalid_scope"),
        ],
    )
    def test_refused_request_goes_back_to_the_app_with_iss(self, client, app, params, error):
        # Act
        response = authorize(client, app, **params)

        # Assert
        # Card 3.3d: the redirect is trusted by now, so the app is told, with state and iss
        assert response.status_code == 302
        assert response.headers["Location"].startswith(REDIRECT + "?")
        query = query_of(response.headers["Location"])
        assert (query["error"], query["state"], query["iss"]) == (error, "xyz", ISSUER)
        assert response.headers["Cache-Control"] == "no-store"
        assert McpConsentRequest.query.count() == 0

    def test_repeated_parameter_goes_to_the_error_page(self, client, app):
        # Act
        # authlib refuses it before it checks the redirect_uri, so the app is not told
        response = authorize(client, app, state=["a", "b"])

        # Assert
        assert_error_page(response, "invalid_request")
        assert McpConsentRequest.query.count() == 0

    def test_a_new_sign_in_replaces_the_pending_request(self, client, app):
        # Arrange
        # Repeated calls must not fill the table
        first = request_id_of(authorize(client, app))

        # Act
        second = request_id_of(authorize(client, app))

        # Assert
        assert [row.id for row in McpConsentRequest.query] == [second] != [first]

    def test_unknown_and_repeated_scopes_are_dropped(self, client, app):
        # Act
        response = authorize(client, app, scope="mcp:read bogus mcp:write mcp:read")

        # Assert
        # Card 3.3c; each scope once (final review, 2026-12-09)
        details = body(client.get(CONSENT + request_id_of(response)))
        assert details["scopes"] == ["mcp:read", "mcp:write"]


class TestConsentDetails(McpFlowTests):
    def test_details(self, client, app):
        # Arrange
        request_id = request_id_of(authorize(client, app))

        # Act
        response = client.get(CONSENT + request_id)

        # Assert
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        # Card 3.4e. Our name for the app, from the allowlist; no logo.
        assert body(response) == {
            "app_name": "Claude Code",
            "app_domain": "claude.ai",
            "redirect_host": "localhost",
            "redirect_uri": REDIRECT,
            "scopes": ["mcp:read"],
            "email": "alice@example.org",
            "csrf_token": McpConsentRequest.query.one().csrf_token,
        }

    @pytest.mark.parametrize("case", ["unknown", "removed"])
    def test_refused(self, client, app, cimd_service, monkeypatch, case):
        # Arrange
        # Another user's, a signed-out, an expired and a used id: the Allow/Deny test below
        # covers them, as both views read the request through the same lookup
        request_id = request_id_of(authorize(client, app))
        if case == "unknown":
            request_id = "nope"
        else:
            monkeypatch.setattr(cimd_service, "allowlist", cimd.Allowlist(()))

        # Act
        response = client.get(CONSENT + request_id)

        # Assert
        assert response.status_code == 404
        assert body(response) == {"error": "consent_request_not_found"}


class TestAllowAndDeny(McpFlowTests):
    @pytest.fixture
    def request_id(self, client, app):
        return request_id_of(authorize(client, app))

    def post(self, client, request_id, **form):
        return client.post(CONSENT + request_id, data=form)

    def csrf(self, request_id):
        return McpConsentRequest.query.get(request_id).csrf_token

    def test_allow_saves_the_grant_and_redirects_with_code_state_and_iss(self, client, request_id):
        # Act
        response = decide(client, request_id)

        # Assert
        # Card 3.6c
        assert response.status_code == 302
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["Location"].startswith(REDIRECT + "?")
        query = query_of(response.headers["Location"])
        assert set(query) == {"code", "state", "iss"}
        assert (query["state"], query["iss"]) == ("xyz", ISSUER)
        # Card 3.6a: the grant
        grant = McpGrant.query.one()
        assert (grant.user_id, grant.client_id, grant.scope) == ("alice", CLAUDE_CODE, "mcp:read")
        assert (grant.generation, grant.revoked_at) == (1, None) and grant.approved_at > 0
        # Card 3.6b: the code, as a hash, tied to app, redirect, PKCE, user and generation
        row = OAuth2Code.query.one()
        assert row.code != query["code"] and len(row.code) == 64
        app_row = extensions.client_metadata_service.query_client(CLAUDE_CODE)
        assert (row.client_id, row.user_id, row.redirect_uri) == (app_row.id, "alice", REDIRECT)
        assert (row.code_challenge_method, row.code_challenge) == (
            "S256",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        )
        assert (row.grant_id, row.grant_generation) == (grant.id, 1)
        # Used once (card 3.4e)
        assert McpConsentRequest.query.count() == 0

    def test_deny_sends_access_denied_with_state_and_iss(self, client, request_id):
        # Act
        response = decide(client, request_id, "deny")

        # Assert
        # Card 3.6d
        assert response.headers["Location"].startswith(REDIRECT + "?")
        query = query_of(response.headers["Location"])
        assert (query["error"], query["state"], query["iss"]) == ("access_denied", "xyz", ISSUER)
        assert "code" not in query
        assert (McpGrant.query.count(), OAuth2Code.query.count()) == (0, 0)
        assert McpConsentRequest.query.count() == 0

    def test_scopes_are_the_union_of_all_approvals(self, client, app):
        # Act
        get_code(client, app, scope="mcp:read")
        get_code(client, app, scope="mcp:write")

        # Assert
        # Card 3.6a; each code keeps its own scope
        assert McpGrant.query.one().scope == "mcp:read mcp:write"
        assert [code.scope for code in OAuth2Code.query.order_by(OAuth2Code.id)] == [
            "mcp:read",
            "mcp:write",
        ]

    def test_approving_again_after_a_revoke_starts_a_new_generation(self, client, app):
        # Arrange
        get_code(client, app, scope="mcp:read mcp:write")
        extensions.client_metadata_service.revoke_grants(McpGrant.user_id == "alice")
        extensions.db.session.commit()

        # Act
        get_code(client, app, scope="mcp:read")

        # Assert
        # Card 3.6f: same row, next generation, only what was approved after the revoke
        grant = McpGrant.query.one()
        assert (grant.generation, grant.revoked_at, grant.scope) == (2, None, "mcp:read")
        assert [code.grant_generation for code in OAuth2Code.query] == [2]

    @pytest.mark.parametrize("case", ["second post", "bob", "signed out", "expired"])
    def test_refused_post_goes_to_the_error_page(self, client, request_id, users, signed_in, case):
        # Arrange
        csrf = self.csrf(request_id)
        if case == "second post":
            self.post(client, request_id, csrf_token=csrf, decision="allow")
        elif case == "bob":
            signed_in.return_value = users[1]
        elif case == "signed out":
            signed_in.return_value = AnonymousUser()
        else:
            McpConsentRequest.query.update({"expires_at": int(time.time()) - 1})
            extensions.db.session.commit()

        # Act
        response = self.post(client, request_id, csrf_token=csrf, decision="allow")

        # Assert
        # Cards 3.4g, 3.6e
        assert_error_page(response, "consent_expired")
        assert OAuth2Code.query.count() == (1 if case == "second post" else 0)

    @pytest.mark.parametrize("csrf", [None, "", "wrong", "café"])
    def test_wrong_csrf_token_is_refused_and_keeps_the_request(self, client, request_id, csrf):
        # Arrange
        # Card 3.4d: the token is bound to the stored request (a user has one at a time)
        form = {"decision": "allow", **({} if csrf is None else {"csrf_token": csrf})}

        # Act
        response = self.post(client, request_id, **form)

        # Assert
        # The browser shows this reply, so it is the website's error page, not JSON
        assert_error_page(response, "invalid_request")
        # Not used up: the right token still works
        assert decide(client, request_id).status_code == 302
        assert OAuth2Code.query.count() == 1

    @pytest.mark.parametrize("decision", [None, "maybe", "ALLOW"])
    def test_other_decisions_are_refused(self, client, request_id, decision):
        # Arrange
        form = {"csrf_token": self.csrf(request_id)}
        if decision is not None:
            form["decision"] = decision

        # Act
        response = self.post(client, request_id, **form)

        # Assert
        assert_error_page(response, "invalid_request")
        assert McpConsentRequest.query.count() == 1

    def test_app_taken_off_the_allowlist_after_the_page_gets_no_code(
        self, client, request_id, cimd_service, monkeypatch
    ):
        # Arrange
        # Card 3.6e: the app is checked again at Allow; card 3.5a: the website's error page
        csrf = self.csrf(request_id)
        monkeypatch.setattr(cimd_service, "allowlist", cimd.Allowlist(()))

        # Act
        response = self.post(client, request_id, csrf_token=csrf, decision="allow")

        # Assert
        assert response.status_code == 302
        assert response.headers["Location"].endswith("?error=invalid_client_id")
        assert (McpGrant.query.count(), OAuth2Code.query.count()) == (0, 0)

    @pytest.mark.parametrize("decision", ["allow", "deny"])
    @pytest.mark.parametrize(
        "change, code",
        [
            # The app's row is gone (dev test P3-18): on the allowlist, but no row
            (
                {"client_id": "https://chatgpt.com/oauth/codex/gone/client.json"},
                "invalid_client_id",
            ),
            # The app's document no longer lists the stored redirect (dev test P3-19)
            ({"redirect_uri": "https://example.org/cb"}, "invalid_redirect_uri"),
        ],
    )
    def test_app_changed_after_the_page_gets_the_error_page_not_json(
        self, client, request_id, cimd_service, monkeypatch, change, code, decision
    ):
        # Arrange
        # The stored request is changed the way a changed app would look at Allow. The gone
        # client_id matches the codex allowlist entry, so only the missing row refuses it.
        csrf = self.csrf(request_id)
        row = McpConsentRequest.query.get(request_id)
        row.params = {**row.params, **change}
        extensions.db.session.commit()

        # Act
        response = self.post(client, request_id, csrf_token=csrf, decision=decision)

        # Assert
        # The browser shows this reply: the website's error page, never authlib's JSON 400
        assert_error_page(response, code)
        assert (McpGrant.query.count(), OAuth2Code.query.count()) == (0, 0)
        # Checked before the request is used up
        assert McpConsentRequest.query.count() == 1


class TestSwitchAndCsrf:
    @pytest.mark.parametrize(
        "method, path",
        [
            ("GET", CONSENT + "x"),
            ("POST", CONSENT + "x"),
            ("POST", "/oauth/token"),
            ("POST", "/oauth/revoke"),
        ],
    )
    def test_off_when_issuer_unset(self, make_app, method, path):
        # Arrange
        client = make_app(MCP_OAUTH_ISSUER=None).test_client()

        # Act
        response = client.open(path, method=method)

        # Assert
        assert response.status_code == 404

    @pytest.mark.parametrize("path", [CONSENT + "x", "/oauth/token", "/oauth/revoke"])
    def test_app_endpoints_need_no_flask_csrf_token(self, make_app, path):
        # Arrange
        # The consent form carries its own token; apps call token and revoke with no cookie
        app = make_app(WTF_CSRF_ENABLED=True)
        with app.app_context():
            base_model.metadata.create_all(bind=app.db.engine)

        # Act
        response = app.test_client().post(path, data={"grant_type": "password", "token": "t"})

        # Assert
        # Our own answer, not Flask-WTF's 400 "The CSRF token is missing"
        assert b"CSRF" not in response.data
        assert response.status_code in (302, 400)
