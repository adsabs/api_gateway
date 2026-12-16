"""MCP OAuth phase 3: MCP tokens, the code exchange and refresh (cards 3.1b-d, 3.7, 3.8, 3.9d)."""

import hashlib
import re
import threading
import time
from urllib.parse import urlsplit

import pytest
from sqlalchemy import text

from apigateway import cimd, extensions, views
from apigateway.models import (
    AnonymousUser,
    McpConsentRequest,
    McpGrant,
    OAuth2Client,
    OAuth2Code,
    OAuth2Token,
    User,
)
from apigateway.tests.testhelper_cimd_documents import CLAUDE_CODE, CODEX
from apigateway.tests.testhelper_mcp_flow import (
    CONSENT,
    REDIRECT,
    VERIFIER,
    McpFlowTests,
    authorize,
    body,
    exchange,
    get_code,
    get_tokens,
    query_of,
    refresh,
    request_id_of,
)

MCP_TOKEN = re.compile(r"scixmcp_[A-Za-z0-9]{40}")
DAY = 24 * 3600


def sha256(value):
    return hashlib.sha256(value.encode()).hexdigest()


def store_codex(cimd_service):
    """Stores the row of a second app, Codex, as its own sign-in would."""
    entry = cimd_service.check_client_id(CODEX)
    fetched = cimd_service.fetch_document(CODEX, entry.host, user_key="alice")
    cimd_service.store_document(CODEX, entry, fetched)


class TestTokens(McpFlowTests):
    def test_tokens_are_scixmcp_and_40_random_characters(self, client, app):
        # Act
        tokens = get_tokens(client, app)

        # Assert
        # Card 3.1c
        assert MCP_TOKEN.fullmatch(tokens["access_token"])
        assert MCP_TOKEN.fullmatch(tokens["refresh_token"])
        assert tokens["access_token"] != tokens["refresh_token"]
        assert get_tokens(client, app)["access_token"] != tokens["access_token"]

    def test_only_hashes_are_stored(self, client, app):
        # Act
        tokens = get_tokens(client, app)

        # Assert
        # Card 3.1b
        row = OAuth2Token.query.one()
        assert row.access_token == sha256(tokens["access_token"])
        assert row.refresh_token == sha256(tokens["refresh_token"])

    def test_row_has_audience_grant_and_chain(self, client, app):
        # Act
        get_tokens(client, app, scope="mcp:read")

        # Assert
        row = OAuth2Token.query.one()
        grant = McpGrant.query.one()
        assert row.audience == app.config["MCP_OAUTH_RESOURCE"]
        assert (row.grant_id, row.grant_generation) == (grant.id, 1)
        assert row.client_id == OAuth2Client.query.filter_by(client_id=CLAUDE_CODE).one().id
        assert (row.user_id, row.scope, row.token_type) == ("alice", "mcp:read", "Bearer")
        assert len(row.chain_id) >= 43
        assert abs(row.chain_ends_at - (time.time() + 30 * DAY)) < 10

    def test_every_v1_route_treats_an_mcp_token_as_unknown(self, client, app, signed_in):
        # Arrange
        # Card 3.1d. Signed out, so only the bearer token can let a call in. The plain token
        # finds no row (only its hash is stored); the stored hash finds the row, so there the
        # audience check alone must refuse it. Each route must answer both exactly as it
        # answers a token that does not exist.
        access_token = get_tokens(client, app)["access_token"]
        stored = OAuth2Token.query.one().access_token
        signed_in.return_value = AnonymousUser()
        routes = [
            (re.sub(r"<[^>]+>", "1", rule.rule), method)
            for rule in app.url_map.iter_rules()
            for method in sorted(rule.methods - {"HEAD", "OPTIONS"})
        ]

        def answer(path, method, bearer):
            # Some views raise in the test app (it propagates errors); the error is the answer
            try:
                headers = {"Authorization": f"Bearer {bearer}"}
                return client.open(path, method=method, headers=headers).status_code
            except Exception as error:
                return type(error).__name__

        # Act
        answers = {
            (path, method): {
                answer(path, method, bearer) for bearer in ("unknown", access_token, stored)
            }
            for path, method in routes
        }

        # Assert
        assert len(routes) > 30
        assert {path for (path, _), seen in answers.items() if seen == {401}} >= {
            "/accounts/protected",
            "/accounts/bootstrap",
            "/accounts/info/1",
        }
        assert {route: seen for route, seen in answers.items() if len(seen) > 1} == {}

    def test_a_personal_token_still_works(self, client, users, signed_in):
        # Arrange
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
        signed_in.return_value = AnonymousUser()

        # Act
        response = client.get("/accounts/protected", headers={"Authorization": "Bearer personal"})

        # Assert
        assert response.status_code == 200


class TestCodeExchange(McpFlowTests):
    def test_reply(self, client, app):
        # Act
        response = exchange(client, get_code(client, app, scope="mcp:read mcp:write"))

        # Assert
        # Card 3.7c
        assert response.status_code == 200
        tokens = body(response)
        assert set(tokens) == {
            "access_token",
            "token_type",
            "expires_in",
            "refresh_token",
            "scope",
        }
        assert (tokens["token_type"], tokens["expires_in"]) == ("Bearer", 3600)
        assert tokens["scope"] == "mcp:read mcp:write"
        # RFC 6749 §5.1: never cached
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["Pragma"] == "no-cache"

    @pytest.mark.parametrize(
        "form, error",
        [
            # Card 3.7e: a second use is the last case; the others use the code up (3.7a)
            ({"code_verifier": VERIFIER[:-1] + "A"}, "invalid_grant"),
            ({"code_verifier": None}, "invalid_request"),
            ({"code_verifier": "short"}, "invalid_request"),
            # Card 3.7b
            ({"redirect_uri": "http://localhost:53122/other"}, "invalid_grant"),
            ({"redirect_uri": None}, "invalid_grant"),
            ({}, None),
        ],
    )
    def test_bad_exchange_uses_the_code_up(self, client, app, form, error):
        # Arrange
        code = get_code(client, app)
        if error is None:
            assert exchange(client, code).status_code == 200

        # Act
        response = exchange(client, code, **form)

        # Assert
        assert response.status_code == 400
        assert body(response)["error"] == (error or "invalid_grant")
        if form.get("code_verifier") == VERIFIER[:-1] + "A":
            assert body(response)["error_description"] == "Code challenge failed."
        # Whatever was wrong, the right request after it fails too
        assert body(exchange(client, code))["error"] == "invalid_grant"
        assert OAuth2Token.query.count() == (1 if error is None else 0)

    def test_code_of_another_app_is_refused(self, client, app, cimd_service):
        # Arrange
        code = get_code(client, app)
        store_codex(cimd_service)

        # Act
        response = exchange(client, code, client_id=CODEX)

        # Assert
        assert body(response)["error"] == "invalid_grant"
        assert OAuth2Token.query.count() == 0

    def test_code_older_than_10_minutes_is_refused(self, client, app):
        # Arrange
        code = get_code(client, app)
        OAuth2Code.query.update({"auth_time": int(time.time()) - 601})
        extensions.db.session.commit()

        # Act
        response = exchange(client, code)

        # Assert
        assert body(response)["error"] == "invalid_grant"

    @pytest.mark.parametrize("change", ["generation = 2", "revoked_at = 1"])
    def test_code_of_an_older_generation_or_revoked_grant_is_refused(self, client, app, change):
        # Arrange
        # Card 3.6g. A revoke also deletes the codes; here only the grant row changes.
        code = get_code(client, app)
        extensions.db.session.execute(text(f"UPDATE mcp_grant SET {change}"))
        extensions.db.session.commit()

        # Act
        response = exchange(client, code)

        # Assert
        assert body(response)["error"] == "invalid_grant"
        assert OAuth2Token.query.count() == 0

    def test_each_consent_starts_its_own_chain(self, client, app):
        # Arrange
        # Card 3.7f: a later consent does not extend, widen or end an earlier chain
        get_tokens(client, app, scope="mcp:read")
        first = OAuth2Token.query.one()
        first.chain_ends_at -= 5 * DAY
        extensions.db.session.commit()
        first_end = first.chain_ends_at

        # Act
        get_tokens(client, app, scope="mcp:write")

        # Assert
        rows = OAuth2Token.query.order_by(OAuth2Token.id).all()
        assert len({row.chain_id for row in rows}) == 2
        assert (rows[0].chain_ends_at, rows[0].scope) == (first_end, "mcp:read")
        assert rows[1].chain_ends_at > first_end + 4 * DAY and rows[1].scope == "mcp:write"
        assert McpGrant.query.one().scope == "mcp:read mcp:write"

    def test_only_form_posts(self, client):
        # Act
        unknown = client.post("/oauth/token", data={"grant_type": "password"})
        as_json = client.post("/oauth/token", json={"grant_type": "authorization_code"})

        # Assert
        # Card 3.7d
        assert body(unknown)["error"] == body(as_json)["error"] == "unsupported_grant_type"
        assert client.get("/oauth/token").status_code == 405


class TestRefresh(McpFlowTests):
    def test_new_tokens_on_each_refresh(self, client, app):
        # Arrange
        old = get_tokens(client, app)

        # Act
        response = refresh(client, old["refresh_token"])

        # Assert
        # Card 3.8a
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        new = body(response)
        assert MCP_TOKEN.fullmatch(new["access_token"]) and MCP_TOKEN.fullmatch(
            new["refresh_token"]
        )
        assert new["refresh_token"] != old["refresh_token"]
        assert (new["expires_in"], new["scope"]) == (3600, "mcp:read")
        old_row, new_row = OAuth2Token.query.order_by(OAuth2Token.id).all()
        assert new_row.refresh_token == sha256(new["refresh_token"])
        assert old_row.refresh_token_revoked_at > 0 and new_row.refresh_token_revoked_at == 0
        assert (new_row.chain_id, new_row.chain_ends_at, new_row.audience) == (
            old_row.chain_id,
            old_row.chain_ends_at,
            old_row.audience,
        )
        assert (new_row.grant_id, new_row.grant_generation) == (old_row.grant_id, 1)

    def test_the_chain_end_is_not_extended_and_caps_the_access_token(self, client, app):
        # Arrange
        # Card 3.8a: a refresh 20 minutes before the chain's end gives a 20 minute token
        tokens = get_tokens(client, app)
        end = int(time.time()) + 1200
        OAuth2Token.query.update({"chain_ends_at": end})
        extensions.db.session.commit()

        # Act
        response = body(refresh(client, tokens["refresh_token"]))

        # Assert
        assert 1195 <= response["expires_in"] <= 1200
        assert OAuth2Token.query.order_by(OAuth2Token.id.desc()).first().chain_ends_at == end

    @pytest.mark.parametrize("offset", [0, -1])
    def test_refused_at_or_after_the_chain_end(self, client, app, offset):
        # Arrange
        tokens = get_tokens(client, app)
        OAuth2Token.query.update({"chain_ends_at": int(time.time()) + offset})
        extensions.db.session.commit()

        # Act
        response = refresh(client, tokens["refresh_token"])

        # Assert
        assert body(response)["error"] == "invalid_grant"
        assert OAuth2Token.query.count() == 1

    def test_reuse_ends_only_its_own_chain_with_an_alert(self, client, app, caplog):
        # Arrange
        # Cards 3.8b, g: two chains of one grant; chain A is refreshed, then its old token is
        # used again. (Calling tools with chain B is scix-mcp's side, phase 4.)
        app.logger.addHandler(caplog.handler)
        chain_a = get_tokens(client, app)
        chain_b = get_tokens(client, app)
        newest_a = body(refresh(client, chain_a["refresh_token"]))

        # Act
        reuse = refresh(client, chain_a["refresh_token"])

        # Assert
        app.logger.removeHandler(caplog.handler)
        assert body(reuse)["error"] == "invalid_grant"
        # Chain A is gone, its newest token too; chain B and the grant stay
        assert body(refresh(client, newest_a["refresh_token"]))["error"] == "invalid_grant"
        assert refresh(client, chain_b["refresh_token"]).status_code == 200
        assert McpGrant.query.one().revoked_at is None
        alerts = [r for r in caplog.records if "refresh token reused" in r.getMessage()]
        assert len(alerts) == 1 and alerts[0].levelname == "ERROR"
        assert "2 tokens deleted" in alerts[0].getMessage()
        assert chain_a["refresh_token"] not in caplog.text

    @pytest.mark.parametrize(
        "asked, gets",
        [
            (None, "mcp:read"),
            ("mcp:read mcp:write", "mcp:read"),
            ("mcp:read bogus", "mcp:read"),
            ("bogus", "invalid_scope"),
        ],
    )
    def test_refresh_drops_scopes_the_token_does_not_hold(self, client, app, asked, gets):
        # Arrange
        # Card 3.8f: the grant holds both scopes, the token only its own. Extra scopes are
        # dropped as at /authorize; authlib alone would refuse the refresh (final review)
        narrow = get_tokens(client, app, scope="mcp:read")
        get_tokens(client, app, scope="mcp:write")
        form = {"scope": asked} if asked else {}

        # Act
        reply = body(refresh(client, narrow["refresh_token"], **form))

        # Assert
        assert reply.get("scope", reply.get("error")) == gets

    def test_narrower_scope_lasts_for_the_chain(self, client, app):
        # Arrange
        tokens = get_tokens(client, app, scope="mcp:read mcp:write")

        # Act
        narrowed = body(refresh(client, tokens["refresh_token"], scope="mcp:read"))
        next_one = body(refresh(client, narrowed["refresh_token"]))

        # Assert
        assert (narrowed["scope"], next_one["scope"]) == ("mcp:read", "mcp:read")

    def test_unknown_refresh_token_answers_invalid_grant(self, client, app):
        # Arrange
        get_tokens(client, app)

        # Act
        response = refresh(client, "scixmcp_" + "x" * 40)

        # Assert
        # Card 3.8e
        assert response.status_code == 400
        assert body(response)["error"] == "invalid_grant"

    def test_another_apps_refresh_token_is_refused(self, client, app, cimd_service):
        # Arrange
        tokens = get_tokens(client, app)
        store_codex(cimd_service)

        # Act
        response = refresh(client, tokens["refresh_token"], client_id=CODEX)

        # Assert
        assert body(response)["error"] == "invalid_grant"
        # Not a reuse: the right app's chain still works
        assert refresh(client, tokens["refresh_token"]).status_code == 200

    @pytest.mark.parametrize("change", ["generation = 2", "revoked_at = 1"])
    def test_older_generation_or_revoked_grant_is_refused(self, client, app, change):
        # Arrange
        # Card 3.9d
        tokens = get_tokens(client, app)
        extensions.db.session.execute(text(f"UPDATE mcp_grant SET {change}"))
        extensions.db.session.commit()

        # Act
        response = refresh(client, tokens["refresh_token"])

        # Assert
        assert body(response)["error"] == "invalid_grant"
        assert OAuth2Token.query.count() == 1

    def test_app_taken_off_the_allowlist_is_refused(self, client, app, cimd_service, monkeypatch):
        # Arrange
        # Card 3.8d
        tokens = get_tokens(client, app)
        monkeypatch.setattr(cimd_service, "allowlist", cimd.Allowlist(()))

        # Act
        response = refresh(client, tokens["refresh_token"])

        # Assert
        assert response.status_code == 400 and body(response)["error"] == "invalid_client"


class TestLocks(McpFlowTests):
    """Two requests at once (Postgres only). A test holds the grant row (or the consent
    request row), starts the requests, waits until Postgres shows them blocked on it, then
    lets go."""

    @pytest.fixture
    def hold_grant(self, app, signed_in):
        if extensions.db.engine.dialect.name != "postgresql":
            pytest.skip("row locks need Postgres (GATEWAY_TEST_DATABASE_URI)")
        engine = extensions.db.engine  # the threads have no app context to look it up
        holders = []

        class Holder:
            """Another connection that holds the rows of `table` until let_go(waiters)."""

            def __init__(self, revoke, table):
                # The test's own session must not hold a read lock that the holders wait
                # behind. Apps call /token with no website session, so nobody is signed in.
                signed_in.return_value = AnonymousUser()
                extensions.db.session.remove()
                self.connection = engine.connect()
                holders.append(self.connection)
                self.transaction = self.connection.begin()
                self.connection.execute(text(f"SELECT id FROM {table} FOR UPDATE"))
                if revoke:
                    self.connection.execute(text("UPDATE mcp_grant SET revoked_at = 1"))

            def let_go(self, waiters):
                # Commit only once Postgres shows the waiters blocked, so the test proves
                # they waited (a fixed delay could fire before they got there)
                self.wait_for(waiters)
                self.transaction.commit()

            def wait_for(self, waiters):
                deadline = time.monotonic() + 10
                with engine.connect() as watcher:
                    while time.monotonic() < deadline:
                        blocked = watcher.execute(
                            text("SELECT count(*) FROM pg_locks WHERE NOT granted")
                        ).scalar()
                        if blocked >= waiters:
                            return
                        time.sleep(0.05)
                # Fail here, not later: a waiter that never blocked proves nothing
                pytest.fail(f"{waiters} waiting request(s) never blocked within 10 s")

        yield lambda revoke=False, table="mcp_grant": Holder(revoke, table)
        for connection in holders:
            connection.close()

    def run_together(self, app, calls, let_go):
        results = []
        threads = [
            threading.Thread(target=lambda c=call: results.append(c(app.test_client())))
            for call in calls
        ]
        for thread in threads:
            thread.start()
        let_go()
        for thread in threads:
            thread.join(20)
        extensions.db.session.expire_all()
        return sorted(response.status_code for response in results)

    def test_two_refreshes_with_one_token_cannot_both_win(self, client, app, hold_grant):
        # Arrange
        # Card 3.8c
        tokens = get_tokens(client, app)
        holder = hold_grant()

        # Act
        results = self.run_together(
            app, [lambda c: refresh(c, tokens["refresh_token"])] * 2, lambda: holder.let_go(2)
        )

        # Assert
        # One won; the other found the token replaced, a reuse, which ends the chain
        assert results == [200, 400]
        assert OAuth2Token.query.count() == 0

    def test_two_exchanges_of_one_code_cannot_both_win(self, client, app, hold_grant):
        # Arrange
        code = get_code(client, app)
        holder = hold_grant()

        # Act
        results = self.run_together(
            app, [lambda c: exchange(c, code)] * 2, lambda: holder.let_go(2)
        )

        # Assert
        assert results == [200, 400]
        assert OAuth2Token.query.count() == 1

    def test_an_exchange_or_refresh_waiting_for_a_revoke_gets_nothing(
        self, client, app, hold_grant
    ):
        # Arrange
        # Card 3.9d: the grant is locked when issuing, and checked once the lock is ours
        tokens = get_tokens(client, app)
        code = get_code(client, app)
        holder = hold_grant(revoke=True)

        # Act
        results = self.run_together(
            app,
            [lambda c: exchange(c, code), lambda c: refresh(c, tokens["refresh_token"])],
            lambda: holder.let_go(2),
        )

        # Assert
        assert results == [400, 400]
        assert OAuth2Token.query.count() == 1

    def test_an_exchange_or_refresh_waiting_for_an_account_delete_gets_nothing(
        self, client, app, hold_grant
    ):
        # Arrange
        # The account delete holds the grant and removes the user, so the grant, its codes
        # and tokens are gone when the waiters get the lock. They must refuse, not crash.
        tokens = get_tokens(client, app)
        code = get_code(client, app)
        holder = hold_grant()
        holder.connection.execute(text("DELETE FROM \"user\" WHERE fs_uniquifier = 'alice'"))

        # Act
        results = self.run_together(
            app,
            [lambda c: exchange(c, code), lambda c: refresh(c, tokens["refresh_token"])],
            lambda: holder.let_go(2),
        )

        # Assert
        assert results == [400, 400]
        assert OAuth2Token.query.count() == 0

    def test_an_account_delete_waits_for_a_token_being_issued(
        self, client, app, hold_grant, signed_in
    ):
        # Arrange
        # An issuer holds the grant. The delete must wait for the grant before it touches the
        # user row; if it took the user row first, the issuer's insert (which needs the user
        # row) and the delete would wait for each other, and Postgres would abort one.
        get_tokens(client, app)
        row = OAuth2Token.query.one()
        client_id, grant_id = row.client_id, row.grant_id
        issuer = hold_grant()
        # Alice signs in again, with her roles loaded: the thread's request has no session
        alice = User.query.filter_by(fs_uniquifier="alice").one()
        alice.roles
        signed_in.return_value = alice
        extensions.db.session.remove()
        replies = []

        def delete_account():
            # The view itself: the CSRF check of the full request is not under test here
            with app.test_request_context("/accounts/user", method="DELETE"):
                replies.append(views.UserManagementView().delete())

        deleting = threading.Thread(target=delete_account)

        # Act
        deleting.start()
        issuer.wait_for(1)
        issuer.connection.execute(
            text(
                "INSERT INTO oauth2token (client_id, user_id, access_token, token_type, "
                "issued_at, expires_in, access_token_revoked_at, refresh_token_revoked_at, "
                "grant_id) VALUES (:client, 'alice', 'issued-meanwhile', 'Bearer', 0, 1, 0, 0, "
                ":grant)"
            ),
            client=client_id,
            grant=grant_id,
        )
        issuer.transaction.commit()
        deleting.join(20)
        if deleting.is_alive():
            # A delete stuck on a lock also blocks the teardown, so the run would hang: cancel
            # the wait, so the thread ends, its session rolls back, and the test fails.
            with extensions.db.engine.connect() as watcher:
                watcher.execute(
                    text(
                        "SELECT pg_cancel_backend(pid) FROM pg_stat_activity "
                        "WHERE wait_event_type = 'Lock' AND datname = current_database()"
                    )
                )
            deleting.join(20)

        # Assert
        extensions.db.session.expire_all()
        assert replies == [({"message": "success"}, 200)]
        assert User.query.filter_by(fs_uniquifier="alice").count() == 0
        assert OAuth2Token.query.count() == 0

    def test_a_revoke_deletes_a_token_issued_while_it_waits(self, client, app, hold_grant):
        # Arrange
        # The grant-lock rule from the revoke's side: an issuer holds the grant and has added
        # a token, not committed yet. The revoke waits for it, then must delete that token.
        get_tokens(client, app)
        row = OAuth2Token.query.one()
        issuer = hold_grant()
        issuer.connection.execute(
            text(
                "INSERT INTO oauth2token (client_id, user_id, access_token, token_type, "
                "issued_at, expires_in, access_token_revoked_at, refresh_token_revoked_at, "
                "grant_id) VALUES (:client, 'alice', 'issued-meanwhile', 'Bearer', 0, 1, 0, 0, "
                ":grant)"
            ),
            client=row.client_id,
            grant=row.grant_id,
        )

        def revoke():
            with app.app_context():
                extensions.client_metadata_service.revoke_grants(McpGrant.user_id == "alice")
                extensions.db.session.commit()

        # Act
        revoking = threading.Thread(target=revoke)
        revoking.start()
        issuer.let_go(1)
        revoking.join(20)

        # Assert
        extensions.db.session.expire_all()
        assert OAuth2Token.query.count() == 0

    @pytest.mark.parametrize("decisions", [("allow", "allow"), ("allow", "deny")])
    def test_two_consent_posts_cannot_both_go_on(
        self, client, app, hold_grant, signed_in, decisions
    ):
        # Arrange
        # A double click, or Allow in one tab and Deny in another. A request works once
        # (views.py:365-367): the post whose delete removes the row goes on, the other gets
        # "expired". The holder keeps the request row locked until both posts wait on it.
        request_id = request_id_of(authorize(client, app))
        csrf = body(client.get(CONSENT + request_id))["csrf_token"]
        alice = User.query.filter_by(fs_uniquifier="alice").one()
        alice.roles  # loaded now: the threads have no session to load them
        holder = hold_grant(table="mcp_consent_request")
        signed_in.return_value = alice
        replies = []

        def post(decision):
            # Both posts carry the page's form, as the browser sends it
            data = {"csrf_token": csrf, "decision": decision}
            replies.append(app.test_client().post(CONSENT + request_id, data=data))

        posting = [threading.Thread(target=post, args=(decision,)) for decision in decisions]

        # Act
        for thread in posting:
            thread.start()
        holder.let_go(2)
        for thread in posting:
            thread.join(20)

        # Assert
        locations = sorted(reply.headers["Location"] for reply in replies)
        to_app = [location for location in locations if location.startswith(REDIRECT)]
        expired = [location for location in locations if location not in to_app]
        assert len(to_app) == 1 and len(expired) == 1
        assert urlsplit(expired[0]).path == "/user/account/oauth-error"
        assert query_of(expired[0]) == {"error": "consent_expired"}
        extensions.db.session.expire_all()
        assert McpConsentRequest.query.count() == 0
        if "code" in query_of(to_app[0]):
            # Allow won: one grant and one code, not two
            assert McpGrant.query.count() == 1 and OAuth2Code.query.count() == 1
        else:
            # Only Allow-Deny can get here: Deny won, so nothing was saved
            assert decisions == ("allow", "deny")
            assert query_of(to_app[0])["error"] == "access_denied"
            assert McpGrant.query.count() == 0 and OAuth2Code.query.count() == 0
