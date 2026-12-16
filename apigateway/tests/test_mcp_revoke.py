"""MCP OAuth phase 3: revoke, password change, account delete, and cleanup (3.9, 3.10)."""

import time

import pytest

from apigateway import cimd, cli, extensions, views
from apigateway.models import (
    AnonymousUser,
    McpConsentRequest,
    McpGrant,
    OAuth2Client,
    OAuth2Code,
    OAuth2Token,
)
from apigateway.tests.testhelper_cimd_documents import CLAUDE_CODE
from apigateway.tests.testhelper_mcp_flow import (
    McpFlowTests,
    authorize,
    body,
    get_code,
    get_tokens,
    refresh,
)

REVOKE = "/oauth/revoke"


def revoke(client, token, client_id=CLAUDE_CODE):
    return client.post(REVOKE, data={"token": token, "client_id": client_id})


class TestRevokeEndpoint(McpFlowTests):
    @pytest.mark.parametrize("which", ["access_token", "refresh_token"])
    def test_any_token_revokes_the_whole_grant(self, client, app, which):
        # Arrange
        # Card 3.9a: two chains and an unused code of one grant
        first = get_tokens(client, app)
        second = get_tokens(client, app)
        get_code(client, app)

        # Act
        response = revoke(client, first[which])

        # Assert
        assert response.status_code == 200 and body(response) == {}
        assert response.headers["Cache-Control"] == "no-store"
        assert (OAuth2Token.query.count(), OAuth2Code.query.count()) == (0, 0)
        assert body(refresh(client, second["refresh_token"]))["error"] == "invalid_grant"
        # The grant row stays, marked
        assert McpGrant.query.one().revoked_at is not None

    @pytest.mark.parametrize("token", ["scixmcp_" + "x" * 40, "personal"])
    def test_unknown_token_answers_200_and_changes_nothing(self, client, app, users, token):
        # Arrange
        # RFC 7009 §2.2. A personal token is not an MCP token: never revoked here.
        get_tokens(client, app)
        personal = OAuth2Client(user_id="alice", client_id="personal", client_id_issued_at=0)
        extensions.db.session.add(personal)
        extensions.db.session.flush()
        extensions.db.session.add(
            OAuth2Token(
                client_id=personal.id,
                user_id="alice",
                access_token="personal",
                token_type="Bearer",
            )
        )
        extensions.db.session.commit()

        # Act
        response = revoke(client, token)

        # Assert
        assert response.status_code == 200
        assert OAuth2Token.query.count() == 2
        assert McpGrant.query.one().revoked_at is None

    def test_unknown_app_is_refused(self, client, app):
        # Arrange
        tokens = get_tokens(client, app)

        # Act
        response = revoke(client, tokens["access_token"], client_id="https://evil.example/app")

        # Assert
        assert response.status_code == 400 and body(response)["error"] == "invalid_client"
        assert OAuth2Token.query.count() == 1

    @pytest.mark.parametrize("case", ["off the allowlist", "no document copy"])
    def test_removed_app_or_app_with_no_copy_can_still_revoke(
        self, client, app, cimd_service, monkeypatch, case
    ):
        # Arrange
        # Card 3.9e. A disabled app is one taken off the allowlist (no separate switch).
        tokens = get_tokens(client, app)
        if case == "off the allowlist":
            monkeypatch.setattr(cimd_service, "allowlist", cimd.Allowlist(()))
        else:
            OAuth2Client.query.filter_by(client_id=CLAUDE_CODE).update(
                {"cimd_document": None, "cimd_fetched_at": None}
            )
            extensions.db.session.commit()

        # Act
        response = revoke(client, tokens["refresh_token"])

        # Assert
        assert response.status_code == 200
        assert OAuth2Token.query.count() == 0


class TestPasswordChange(McpFlowTests):
    def test_new_password_revokes_every_grant_of_the_user_only(
        self, client, app, users, signed_in
    ):
        # Arrange
        # Card 3.9c
        alice_tokens = get_tokens(client, app)
        signed_in.return_value = users[1]
        get_tokens(client, app)
        signed_in.return_value = users[0]

        # Act
        extensions.security_service.change_password(users[0], "N3w-password!")

        # Assert
        assert body(refresh(client, alice_tokens["refresh_token"]))["error"] == "invalid_grant"
        grants = {grant.user_id: grant.revoked_at for grant in McpGrant.query}
        assert grants["alice"] is not None and grants["bob"] is None
        assert [token.user_id for token in OAuth2Token.query] == ["bob"]


class TestAccountDelete(McpFlowTests):
    def test_account_delete_revokes_the_grants_of_that_user_only(
        self, client, app, users, signed_in
    ):
        # Arrange
        # The user's own grants go with the user row anyway, so only another user's grant
        # shows that the delete does not revoke too much
        get_tokens(client, app)
        signed_in.return_value = users[1]
        bob_tokens = get_tokens(client, app)
        signed_in.return_value = users[0]

        # Act
        with app.test_request_context("/accounts/user", method="DELETE"):
            reply = views.UserManagementView().delete()

        # Assert
        assert reply == ({"message": "success"}, 200)
        extensions.db.session.expire_all()
        assert McpGrant.query.filter_by(user_id="bob").one().revoked_at is None
        signed_in.return_value = AnonymousUser()
        assert refresh(client, bob_tokens["refresh_token"]).status_code == 200


class TestCleanup(McpFlowTests):
    @pytest.fixture
    def run_cleanup(self, signed_in):
        def run():
            # The `cleanup tokens` command, without click and its own app: on the test app
            cli.cleanup_tokens.callback.__wrapped__()
            # Its app context ends the session; Alice's row object goes back into the new one
            signed_in.return_value = extensions.db.session.merge(signed_in.return_value)

        return run

    def test_expired_access_tokens_and_replaced_refresh_tokens_stay_until_chain_end(
        self, client, app, run_cleanup
    ):
        # Arrange
        # Card 3.10a: the access token expired, the refresh token replaced, the chain live
        tokens = get_tokens(client, app)
        newest = body(refresh(client, tokens["refresh_token"]))
        OAuth2Token.query.update({"issued_at": int(time.time()) - 7200})
        extensions.db.session.commit()

        # Act
        run_cleanup()

        # Assert
        assert OAuth2Token.query.count() == 2
        assert OAuth2Client.query.filter_by(client_id=CLAUDE_CODE).count() == 1
        # A reuse is still caught, so it still ends the chain
        assert body(refresh(client, tokens["refresh_token"]))["error"] == "invalid_grant"
        assert body(refresh(client, newest["refresh_token"]))["error"] == "invalid_grant"

    def test_after_the_chain_end_every_row_goes_and_the_grant_stays(
        self, client, app, run_cleanup
    ):
        # Arrange
        # Cards 3.10b, d: one ended chain (two rows), one live chain
        ended = get_tokens(client, app)
        refresh(client, ended["refresh_token"])
        OAuth2Token.query.update({"chain_ends_at": int(time.time()) - 1})
        extensions.db.session.commit()
        get_tokens(client, app)

        # Act
        run_cleanup()

        # Assert
        assert OAuth2Token.query.count() == 1
        assert McpGrant.query.count() == 1

    def test_personal_tokens_stay_and_mcp_rows_go_only_at_the_chain_end(
        self, client, app, run_cleanup
    ):
        # Arrange
        # The cleanup job runs every 5 minutes on all tokens: it must never take a personal
        # token or the shared app row, and must keep its old work on expired website tokens
        now = int(time.time())
        ended = get_tokens(client, app)
        OAuth2Token.query.update({"chain_ends_at": now - 1, "issued_at": now - 7200})
        extensions.db.session.commit()
        live = get_tokens(client, app)
        OAuth2Token.query.filter(OAuth2Token.chain_ends_at > now).update({"issued_at": now - 7200})
        rows = {}
        for name, expires_in in [("personal", 10**9), ("temporary", 3600)]:
            # A personal token expires in 2050; a temporary website token after 24 h at most
            rows[name] = OAuth2Client(user_id="alice", client_id=name, client_id_issued_at=0)
            extensions.db.session.add(rows[name])
            extensions.db.session.flush()
            extensions.db.session.add(
                OAuth2Token(
                    client_id=rows[name].id,
                    user_id="alice",
                    access_token=name,
                    token_type="Bearer",
                    is_personal=name == "personal",
                    issued_at=now - 7200,
                    expires_in=expires_in,
                )
            )
        extensions.db.session.commit()

        # Act
        run_cleanup()

        # Assert
        left = {t.access_token for t in OAuth2Token.query}
        assert "personal" in left and "temporary" not in left
        assert {c.client_id for c in OAuth2Client.query} == {"personal", CLAUDE_CODE}
        # Only the live chain's MCP row is left; the ended chain's row went
        assert OAuth2Token.query.filter(OAuth2Token.grant_id.isnot(None)).count() == 1
        assert refresh(client, live["refresh_token"]).status_code == 200
        assert body(refresh(client, ended["refresh_token"]))["error"] == "invalid_grant"

    def test_expired_codes_and_consent_requests_go(self, client, app, run_cleanup):
        # Arrange
        get_code(client, app)
        authorize(client, app)
        get_code(client, app)
        OAuth2Code.query.filter(OAuth2Code.id == OAuth2Code.query.first().id).update(
            {"auth_time": int(time.time()) - 601}
        )
        McpConsentRequest.query.update({"expires_at": int(time.time())})
        extensions.db.session.commit()

        # Act
        run_cleanup()

        # Assert
        assert (OAuth2Code.query.count(), McpConsentRequest.query.count()) == (1, 0)
