"""MCP OAuth phase 4: the token exchange (cards 4.2, 4.3), its cleanup and rate-limit scope."""

import base64
import logging
import os
import re
import threading
import time

import adsmutils
import pytest
from flask import g
from sqlalchemy import text

import apigateway
from apigateway import cimd, cli, extensions
from apigateway.models import AnonymousUser, McpGrant, OAuth2Client, OAuth2Token
from apigateway.tests.testhelper_cimd_documents import CLAUDE_CODE, CODEX
from apigateway.tests.testhelper_mcp_api import (
    EXCHANGE_SECRET,
    McpApiTests,
    add_old_kind_token,
    basic,
    exchange_token,
)
from apigateway.tests.testhelper_mcp_flow import body, exchange, get_code, get_tokens, refresh

API_TOKEN = re.compile(r"[A-Za-z0-9]{40}")
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


class TestExchange(McpApiTests):
    def test_reply_and_row(self, client, app, users, signed_in):
        # Arrange
        # The grant holds more than the MCP token: the API token gets the token's scope
        get_tokens(client, app, scope="mcp:write")
        mcp_token = get_tokens(client, app, scope="mcp:read")["access_token"]
        subject = OAuth2Token.query.filter_by(scope="mcp:read").one()
        subject_remaining = subject.issued_at + subject.expires_in - int(time.time())

        # Act
        response = exchange_token(client, mcp_token)

        # Assert
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["Pragma"] == "no-cache"
        reply = body(response)
        assert API_TOKEN.fullmatch(reply["access_token"])
        assert reply["issued_token_type"] == ACCESS_TOKEN_TYPE
        assert (reply["token_type"], reply["scope"]) == ("Bearer", "mcp:read")
        assert 0 < reply["expires_in"] <= subject_remaining
        assert "refresh_token" not in reply
        assert McpGrant.query.one().scope == "mcp:read mcp:write"
        row = OAuth2Token.query.filter_by(access_token=reply["access_token"]).one()
        assert row.audience is None and row.refresh_token is None
        assert (row.scope, row.expires_in) == ("mcp:read", reply["expires_in"])
        assert row.client_id == OAuth2Client.query.filter_by(client_id=CLAUDE_CODE).one().id
        # scix-mcp's client is config only: no row was written
        assert OAuth2Client.query.filter_by(client_id="scix-mcp").count() == 0
        copied = ("user_id", "grant_id", "grant_generation", "chain_id", "chain_ends_at")
        assert [getattr(row, name) for name in copied] == [
            getattr(subject, name) for name in copied
        ]

    def test_lifetime_is_the_rest_of_the_mcp_token(self, client, app):
        # Arrange
        mcp_token = get_tokens(client, app)["access_token"]
        OAuth2Token.query.update({"issued_at": int(time.time()) - 3000})
        extensions.db.session.commit()

        # Act
        reply = body(exchange_token(client, mcp_token))

        # Assert
        assert 590 <= reply["expires_in"] <= 600
        # The stored row, not only the reply: the row is what /v1 checks
        row = OAuth2Token.query.filter_by(access_token=reply["access_token"]).one()
        assert row.expires_in == reply["expires_in"]

    def test_two_exchanges_give_two_tokens(self, client, app):
        # Arrange
        mcp_token = get_tokens(client, app)["access_token"]

        # Act
        first = body(exchange_token(client, mcp_token))["access_token"]
        second = body(exchange_token(client, mcp_token))["access_token"]

        # Assert
        assert first != second
        assert OAuth2Token.query.filter(OAuth2Token.audience.is_(None)).count() == 2

    @pytest.mark.parametrize(
        "case",
        [
            "no basic auth",
            "wrong client id",
            "wrong secret",
            "non-ascii secret",
            "secret in the form",
            "secret not set on the gateway",
            "an app client",
            "an app client with no secret",
            "basic header not utf-8",
        ],
    )
    def test_client_refusals(self, client, app, monkeypatch, case):
        # Arrange
        mcp_token = get_tokens(client, app)["access_token"]
        headers, form = basic(), {}
        if case == "no basic auth":
            headers = {}
        elif case == "wrong client id":
            headers = basic(client_id="other")
        elif case == "wrong secret":
            headers = basic(secret=EXCHANGE_SECRET + "x")
        elif case == "non-ascii secret":
            headers = basic(secret=EXCHANGE_SECRET + "é")
        elif case == "secret in the form":
            headers, form = {}, {"client_id": "scix-mcp", "client_secret": EXCHANGE_SECRET}
        elif case == "secret not set on the gateway":
            monkeypatch.setitem(app.config, "MCP_OAUTH_EXCHANGE_CLIENT_SECRET", None)
        elif case == "an app client":
            headers = basic(client_id=CLAUDE_CODE, secret="anything")
        elif case == "an app client with no secret":
            # As the app calls /token for its code and refresh grants
            headers, form = {}, {"client_id": CLAUDE_CODE}
        else:
            headers = {"Authorization": "Basic " + base64.b64encode(b"scix-mcp:\xff").decode()}
        rows = OAuth2Token.query.count()

        # Act
        response = exchange_token(client, mcp_token, headers=headers, **form)

        # Assert
        assert response.status_code == 401
        assert body(response)["error"] == "invalid_client"
        assert OAuth2Token.query.count() == rows

    @pytest.mark.parametrize(
        "form",
        [
            {"subject_token": None},
            {"subject_token": ""},
            {"subject_token_type": None},
            {"subject_token_type": "urn:ietf:params:oauth:token-type:refresh_token"},
            {"requested_token_type": "urn:ietf:params:oauth:token-type:id_token"},
        ],
    )
    def test_request_refusals(self, client, app, form):
        # Arrange
        mcp_token = get_tokens(client, app)["access_token"]

        # Act
        response = exchange_token(client, form.pop("subject_token", mcp_token), **form)

        # Assert
        assert response.status_code == 400
        assert body(response)["error"] == "invalid_request"
        assert OAuth2Token.query.count() == 1

    def test_requested_token_type_access_token_is_accepted(self, client, app):
        # Arrange
        mcp_token = get_tokens(client, app)["access_token"]

        # Act
        response = exchange_token(client, mcp_token, requested_token_type=ACCESS_TOKEN_TYPE)

        # Assert
        assert response.status_code == 200

    @pytest.mark.parametrize(
        "case",
        [
            "unknown",
            "expired",
            "expires now",
            "refresh token",
            "personal token",
            "exchanged token",
            "other audience",
            "grant revoked",
            "older generation",
            "app off the allowlist",
            "grant gone, token row kept",
        ],
    )
    def test_subject_refusals(self, client, app, cimd_service, monkeypatch, case):
        # Arrange
        tokens = get_tokens(client, app)
        subject = tokens["access_token"]
        now = int(time.time())
        if case == "unknown":
            subject = "scixmcp_" + "x" * 40
        elif case == "expired":
            OAuth2Token.query.update({"issued_at": now - 3601})
        elif case == "expires now":
            # A rest of 0 seconds would be stored as expires_in 0, which never expires
            OAuth2Token.query.update({"issued_at": now - 3600})
        elif case == "refresh token":
            subject = tokens["refresh_token"]
        elif case == "personal token":
            add_old_kind_token("alice", "personal", "api user", personal=True)
            subject = "personal"
        elif case == "exchanged token":
            subject = body(exchange_token(client, subject))["access_token"]
        elif case == "other audience":
            monkeypatch.setitem(app.config, "MCP_OAUTH_RESOURCE", "https://other.example/mcp")
        elif case == "grant revoked":
            # Marked only, rows kept, so the grant check alone must refuse
            McpGrant.query.update({"revoked_at": now})
        elif case == "older generation":
            McpGrant.query.update({"generation": 2})
        elif case == "app off the allowlist":
            monkeypatch.setattr(cimd_service, "allowlist", cimd.Allowlist(()))
        else:
            # Not reachable today (an account delete takes the token rows too): the grant
            # lock finds no grant while the token row is still there. Was a 500.
            monkeypatch.setattr(apigateway.services, "_lock_grant", lambda grant_id: None)
        extensions.db.session.commit()
        rows = OAuth2Token.query.count()

        # Act
        response = exchange_token(client, subject)

        # Assert
        assert response.status_code == 400
        assert body(response)["error"] == "invalid_grant"
        assert OAuth2Token.query.count() == rows

    @pytest.mark.parametrize("grant", ["authorization_code", "refresh_token"])
    def test_scix_mcp_cannot_use_the_app_grants(self, client, app, grant):
        # Arrange
        if grant == "authorization_code":
            code = get_code(client, app)
        else:
            refresh_token = get_tokens(client, app)["refresh_token"]

        # Act
        if grant == "authorization_code":
            response = exchange(client, code, client_id="scix-mcp")
        else:
            response = refresh(client, refresh_token, client_id="scix-mcp")

        # Assert
        assert response.status_code in (400, 401)
        assert body(response)["error"] == "invalid_client"

    def test_off_when_mcp_oauth_is_off(self, client, app, monkeypatch):
        # Arrange
        mcp_token = get_tokens(client, app)["access_token"]
        monkeypatch.setitem(app.config, "MCP_OAUTH_ISSUER", None)

        # Act
        response = exchange_token(client, mcp_token)

        # Assert
        assert response.status_code == 404


def test_exchange_secret_is_read_from_env_and_not_logged(monkeypatch, caplog):
    # Arrange
    # adsmutils logs the new value of each config key it overrides from env at INFO level,
    # so the secret comes from an env name that is not a config key
    secret = "env-exchange-secret-value"
    monkeypatch.setenv("MCP_OAUTH_EXCHANGE_SECRET", secret)
    caplog.set_level(logging.INFO)

    # Act
    conf = adsmutils.load_config(proj_home=os.path.dirname(apigateway.__file__))

    # Assert
    assert conf["MCP_OAUTH_EXCHANGE_CLIENT_SECRET"] == secret
    assert secret not in caplog.text


def test_exchange_secret_drops_the_line_end(monkeypatch):
    # Arrange
    # A Secret made from a file often ends with a line end; scix-mcp trims its copy
    monkeypatch.setenv("MCP_OAUTH_EXCHANGE_SECRET", "env-exchange-secret-value\n")

    # Act
    conf = adsmutils.load_config(proj_home=os.path.dirname(apigateway.__file__))

    # Assert
    assert conf["MCP_OAUTH_EXCHANGE_CLIENT_SECRET"] == "env-exchange-secret-value"


class TestRateLimitScope(McpApiTests):
    def scope_for(self, app, token):
        with app.test_request_context():
            g.authlib_server_oauth2_token = token
            return extensions.limiter_service._scope_func("endpoint")

    def test_all_apps_of_one_user_share_one_count(self, client, app):
        # Arrange
        # Card 4.5b: Alice's Claude Code and Codex, each with its own client row
        self.api_token(client, app)
        codex_tokens = body(
            exchange(client, get_code(client, app, client_id=CODEX), client_id=CODEX)
        )
        self.api_token(client, app, mcp_token=codex_tokens["access_token"])
        exchanged = OAuth2Token.query.filter(OAuth2Token.audience.is_(None)).all()

        # Act
        scopes = {self.scope_for(app, token) for token in exchanged}

        # Assert
        assert len({token.client_id for token in exchanged}) == 2
        assert scopes == {"alice@example.org:mcp"}

    def test_personal_token_keeps_its_own_count(self, client, app, users):
        # Arrange
        add_old_kind_token("alice", "personal", "api user", personal=True)
        token = OAuth2Token.query.filter_by(access_token="personal").one()

        # Act
        scope = self.scope_for(app, token)

        # Assert
        assert scope == f"alice@example.org:{token.client_id}"


class TestExchangedTokenCleanup(McpApiTests):
    @pytest.fixture
    def run_cleanup(self, signed_in):
        def run():
            cli.cleanup_tokens.callback.__wrapped__()
            signed_in.return_value = extensions.db.session.merge(signed_in.return_value)

        return run

    def test_expired_exchanged_tokens_go_and_the_rest_stay(self, client, app, run_cleanup):
        # Arrange
        # Spec 3.10 follow-up. Two exchanged tokens, one expired; the MCP row is expired too
        # but its chain is live, so it stays (phase 3 rule)
        mcp_token = get_tokens(client, app)["access_token"]
        expired = self.api_token(client, app, mcp_token=mcp_token)
        live = self.api_token(client, app, mcp_token=mcp_token)
        add_old_kind_token("alice", "personal", "api user", personal=True)
        old = int(time.time()) - 7200
        OAuth2Token.query.filter(
            (OAuth2Token.access_token == expired) | OAuth2Token.audience.isnot(None)
        ).update({"issued_at": old}, synchronize_session=False)
        extensions.db.session.commit()

        # Act
        run_cleanup()

        # Assert
        left = {token.access_token for token in OAuth2Token.query}
        assert expired not in left
        assert live in left and "personal" in left
        assert OAuth2Token.query.filter(OAuth2Token.audience.isnot(None)).count() == 1
        assert OAuth2Client.query.filter_by(client_id=CLAUDE_CODE).count() == 1


class TestExchangeLocks(McpApiTests):
    """Postgres only, like phase 3's TestLocks: an exchange that waits on the grant lock."""

    @pytest.mark.parametrize("holder_does", ["revoke", "refresh reuse", "user delete"])
    def test_exchange_waiting_for_a_grant_change_gets_invalid_grant(
        self, client, app, signed_in, holder_does
    ):
        # Arrange
        # Card 3.9d for the exchange. A revoke marks the grant and deletes its rows; a
        # refresh-token reuse deletes the chain's rows only. In "user delete" the grant is gone
        # when the lock comes free (_lock_grant gives None), as when an account delete's
        # cascade wins the lock; the exchange must refuse, not crash. All hold the grant lock.
        if extensions.db.engine.dialect.name != "postgresql":
            pytest.skip("row locks need Postgres (GATEWAY_TEST_DATABASE_URI)")
        mcp_token = get_tokens(client, app)["access_token"]
        signed_in.return_value = AnonymousUser()
        extensions.db.session.remove()
        engine = extensions.db.engine
        holder = engine.connect()
        transaction = holder.begin()
        holder.execute(text("SELECT id FROM mcp_grant FOR UPDATE"))
        if holder_does == "user delete":
            holder.execute(text('DELETE FROM "user"'))
        else:
            if holder_does == "revoke":
                holder.execute(text("UPDATE mcp_grant SET revoked_at = 1"))
            holder.execute(text("DELETE FROM oauth2token WHERE grant_id IS NOT NULL"))
        results = []
        waiting = threading.Thread(
            target=lambda: results.append(exchange_token(app.test_client(), mcp_token))
        )

        # Act
        waiting.start()
        deadline = time.monotonic() + 10
        with engine.connect() as watcher:
            while time.monotonic() < deadline:
                blocked = watcher.execute(
                    text("SELECT count(*) FROM pg_locks WHERE NOT granted")
                ).scalar()
                if blocked >= 1:
                    break
                time.sleep(0.05)
        transaction.commit()
        waiting.join(20)
        holder.close()

        # Assert
        assert blocked >= 1
        [response] = results
        assert response.status_code == 400 and body(response)["error"] == "invalid_grant"
        extensions.db.session.expire_all()
        assert OAuth2Token.query.count() == 0
