"""MCP OAuth phase 4: what an exchanged API token may call on /v1 (cards 4.4, 4.5a)."""

import re
import time

import pytest

from apigateway import cimd, extensions, views
from apigateway.models import AnonymousUser, OAuth2Token
from apigateway.tests.testhelper_cimd_documents import CLAUDE_CODE
from apigateway.tests.testhelper_mcp_api import (
    OTHER_CALLS,
    SCIX_MCP_CALLS,
    SERVICES,
    McpApiTests,
    add_old_kind_token,
    call,
)
from apigateway.tests.testhelper_mcp_flow import body, get_tokens, refresh

REVOKE = "/oauth/revoke"
CALL_IDS = [f"{method} {path}" for method, path, _ in SCIX_MCP_CALLS]


class TestAllowedCalls(McpApiTests):
    def sign_out(self, signed_in):
        # Apps call /v1 with no website session: only the bearer token lets a call in
        signed_in.return_value = AnonymousUser()

    @pytest.mark.parametrize("method, path, scope", SCIX_MCP_CALLS, ids=CALL_IDS)
    def test_each_call_by_token_kind(
        self, client, app, signed_in, downstream, method, path, scope
    ):
        # Arrange
        # Spec 7.3: personal and website tokens unchanged; read passes rows 1-7, write all
        add_old_kind_token("alice", "personal", "api user", personal=True)
        add_old_kind_token("alice", "website", "api user", personal=False)
        read = self.api_token(client, app, scope="mcp:read")
        write = self.api_token(client, app, scope="mcp:write")
        self.sign_out(signed_in)

        # Act
        answers = {
            kind: call(client, method, path, token).status_code
            for kind, token in [
                ("personal", "personal"),
                ("website", "website"),
                ("read", read),
                ("write", write),
            ]
        }

        # Assert
        assert answers == {
            "personal": 200,
            "website": 200,
            "read": 200 if scope == "mcp:read" else 403,
            "write": 200,
        }
        forwarded = getattr(downstream, method.lower()).call_count
        assert forwarded == (4 if scope == "mcp:read" else 3)

    def test_write_only_token_also_passes_read_calls(self, client, app, signed_in):
        # Arrange
        # Plan decision 10: mcp:write includes mcp:read, also with no mcp:read in the token
        write_only = self.api_token(client, app, scope="mcp:write")
        assert OAuth2Token.query.filter_by(access_token=write_only).one().scope == "mcp:write"
        self.sign_out(signed_in)

        # Act
        answer = call(client, "GET", "/search/query", write_only)

        # Assert
        assert answer.status_code == 200

    def test_call_goes_downstream_as_the_user(self, client, app, users, signed_in, downstream):
        # Arrange
        token = self.api_token(client, app)
        self.sign_out(signed_in)

        # Act
        call(client, "GET", "/search/query", token)

        # Assert
        headers = downstream.get.call_args.kwargs["headers"]
        assert headers["X-api-uid"] == str(users[0].id)

    @pytest.mark.parametrize("case", OTHER_CALLS)
    def test_other_calls_are_refused(self, client, app, signed_in, case):
        # Arrange
        # Spec 7.4: another route, a wrong method, an extra segment, a bad id; a personal
        # token with the same call still passes (the routes exist)
        method, path = OTHER_CALLS[case]
        add_old_kind_token("alice", "personal", "api user", personal=True)
        token = self.api_token(client, app, scope="mcp:write")
        self.sign_out(signed_in)

        # Act
        exchanged = call(client, method, path, token)
        personal = call(client, method, path, "personal")

        # Assert
        assert exchanged.status_code == 403
        assert personal.status_code == 200

    def test_every_gateway_view_refuses_it(self, client, app, signed_in):
        # Arrange
        # Spec 7.4, phase 3's every-route list. A view that checks tokens must answer 403; a
        # view that does not read tokens must answer as it does to an unknown token.
        token = self.api_token(client, app, scope="mcp:read mcp:write")
        self.sign_out(signed_in)
        proxied = tuple(deploy_path for deploy_path, _ in SERVICES.values())
        routes = [
            (re.sub(r"<[^>]+>", "1", rule.rule), method)
            for rule in app.url_map.iter_rules()
            if not rule.rule.startswith(proxied)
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
        answers = {route: (answer(*route, token), answer(*route, "unknown")) for route in routes}

        # Assert
        assert len(routes) > 30
        refused = {route for route, (exchanged, _) in answers.items() if exchanged == 403}
        assert {path for path, _ in refused} >= {
            "/accounts/protected",
            "/accounts/bootstrap",
            "/accounts/info/1",
        }
        assert {
            route: seen
            for route, seen in answers.items()
            if route not in refused
            if seen[0] != seen[1]
        } == {}


class TestHeldTokenStops(McpApiTests):
    """Spec 7.5: scix-mcp holds an API token; each event makes its next call 401."""

    def next_call(self, client, signed_in, token):
        signed_in.return_value = AnonymousUser()
        return call(client, "GET", "/search/query", token).status_code

    @pytest.mark.parametrize(
        "event",
        ["revoke", "password change", "account delete", "app off the allowlist", "expiry"],
    )
    def test_event_stops_the_token(
        self, client, app, users, signed_in, cimd_service, monkeypatch, event
    ):
        # Arrange
        mcp_token = get_tokens(client, app)["access_token"]
        token = self.api_token(client, app, mcp_token=mcp_token)
        # Apps and scix-mcp stay signed out from here on
        assert self.next_call(client, signed_in, token) == 200

        # Act
        if event == "revoke":
            client.post(REVOKE, data={"token": mcp_token, "client_id": CLAUDE_CODE})
        elif event == "password change":
            extensions.security_service.change_password(users[0], "N3w-password!")
        elif event == "account delete":
            # The view itself, as TestLocks calls it: the CSRF check is not under test here
            signed_in.return_value = users[0]
            with app.test_request_context("/accounts/user", method="DELETE"):
                views.UserManagementView().delete()
        elif event == "app off the allowlist":
            monkeypatch.setattr(cimd_service, "allowlist", cimd.Allowlist(()))
        else:
            OAuth2Token.query.filter_by(access_token=token).update(
                {"issued_at": int(time.time()) - 3601}
            )
            extensions.db.session.commit()

        # Assert
        assert self.next_call(client, signed_in, token) == 401

    def test_refresh_reuse_stops_only_its_own_chain(self, client, app, signed_in, users):
        # Arrange
        # Card 3.8g second half: the other chain's API token still works
        reused = get_tokens(client, app)
        other = get_tokens(client, app)
        reused_api = self.api_token(client, app, mcp_token=reused["access_token"])
        other_api = self.api_token(client, app, mcp_token=other["access_token"])
        refresh(client, reused["refresh_token"])

        # Act
        response = refresh(client, reused["refresh_token"])

        # Assert
        assert body(response)["error"] == "invalid_grant"
        assert self.next_call(client, signed_in, reused_api) == 401
        assert self.next_call(client, signed_in, other_api) == 200
