import io
import json
import logging
import os
import socket
import time
import types

import pytest
import redis
import requests

from apigateway import cimd, config
from apigateway.cimd import (
    APP_NOT_ALLOWED,
    CLIENT_ID_MISMATCH,
    INVALID_CLIENT_ID,
    INVALID_CLIENT_METADATA,
    LIMIT_HIT,
    TRY_AGAIN_LATER,
    USER_AGENT,
    Allowlist,
    CimdError,
    check_client_id_url,
    download_document,
    parse_allowlist,
    redirect_uri_allowed,
    validate_document,
)
from apigateway.services import ClientMetadataService
from apigateway.tests.testhelper_cimd_documents import (
    ANTIGRAVITY,
    CHATGPT,
    CHATGPT_ID,
    CLAUDE_CODE,
    CLAUDE_WEB,
    CODEX,
    CODEX_ID,
    CODEX_ID_LOCAL,
    COPILOT_CLI,
    VSCODE,
    ZED,
    read_fixture,
    real_document,
)

# The logger check_client_id_url writes to; the service passes its own
LOG = logging.getLogger("test_cimd")


def default_allowlist() -> Allowlist:
    return Allowlist(parse_allowlist(config.MCP_OAUTH_ALLOWLIST))


class TestAllowlist:
    def test_codex_wins_whatever_the_order(self):
        # Arrange
        # ChatGPT's {id} pattern first: the most specific pattern must still win
        allowlist = Allowlist(parse_allowlist(list(reversed(config.MCP_OAUTH_ALLOWLIST))))

        # Act / Assert
        assert check_client_id_url(CODEX, allowlist, LOG).key == "codex"
        assert (
            check_client_id_url(CODEX.replace("codex/", "codex/x/"), allowlist, LOG).key == "codex"
        )

    def test_chatgpt_never_takes_codex_as_id(self):
        # Arrange
        # Without the Codex entry, /oauth/codex/client.json must not become "ChatGPT"
        entries = [e for e in config.MCP_OAUTH_ALLOWLIST if e["key"] != "codex"]
        allowlist = Allowlist(parse_allowlist(entries))

        # Act / Assert
        with pytest.raises(CimdError) as error:
            check_client_id_url(CODEX, allowlist, LOG)
        assert error.value.code == APP_NOT_ALLOWED


class TestCheckClientIdUrl:
    @pytest.mark.parametrize(
        "client_id, code",
        [
            # Not an https URL of at most 512 characters
            ("https://claude.ai/" + "a" * 600, INVALID_CLIENT_ID),
            ("HTTPS://claude.ai/oauth/claude-code-client-metadata", INVALID_CLIENT_ID),
            ("http://claude.ai/oauth/claude-code-client-metadata", INVALID_CLIENT_ID),
            # Every other rule of card 2.4 holds because the whole URL must match an entry
            ("https://claudе.ai/oauth/claude-code-client-metadata", APP_NOT_ALLOWED),  # Cyrillic
            ("https://claude.ai\\@evil.example/x", APP_NOT_ALLOWED),
            (CLAUDE_CODE + "#x", APP_NOT_ALLOWED),
            (CLAUDE_CODE + "?x=1", APP_NOT_ALLOWED),
            (CLAUDE_CODE + "\n", APP_NOT_ALLOWED),
            ("https://[::1/x", APP_NOT_ALLOWED),  # unclosed bracket
            ("https://user@claude.ai/oauth/claude-code-client-metadata", APP_NOT_ALLOWED),
            ("https://claude.ai:443/oauth/claude-code-client-metadata", APP_NOT_ALLOWED),
            ("https:///oauth/claude-code-client-metadata", APP_NOT_ALLOWED),  # no host
            ("https://Claude.ai/oauth/claude-code-client-metadata", APP_NOT_ALLOWED),
            ("https://claude.ai/", APP_NOT_ALLOWED),  # no path
            ("https://chatgpt.com/oauth/../oauth/client.json", APP_NOT_ALLOWED),
            ("https://chatgpt.com/oauth/%2E/client.json", APP_NOT_ALLOWED),
            ("https://claude.ai/OAuth/claude-code-client-metadata", APP_NOT_ALLOWED),
            ("https://evil.claude.ai/oauth/claude-code-client-metadata", APP_NOT_ALLOWED),
            ("https://claude.ai.evil.example/oauth/claude-code-client-metadata", APP_NOT_ALLOWED),
            ("https://chatgpt.com/oauth/a/b/client.json", APP_NOT_ALLOWED),
            ("https://chatgpt.com/oauth/a.b/client.json", APP_NOT_ALLOWED),
            ("https://chatgpt.com/oauth/client.jsonx", APP_NOT_ALLOWED),
        ],
    )
    def test_refused(self, client_id, code):
        # Act / Assert
        with pytest.raises(CimdError) as error:
            check_client_id_url(client_id, default_allowlist(), LOG)
        assert error.value.code == code


def entry(**fields):
    """One valid allowlist entry; fields override."""
    return {"key": "a", "host": "claude.ai", "paths": ["/x"], "name": "A", **fields}


class TestParseAllowlist:
    @pytest.mark.parametrize(
        "value",
        [
            "claude.ai",
            ["not-an-object"],
            [{"key": "a", "host": "claude.ai"}],
            [{"key": "a", "host": "claude.ai", "paths": ["/x"]}],  # no name (phase 3)
            [entry(), entry(host="vscode.dev")],  # one key used twice
        ],
    )
    def test_bad_shape(self, value):
        # Act / Assert
        with pytest.raises(ValueError, match="MCP_OAUTH_ALLOWLIST"):
            parse_allowlist(value)

    def test_create_app_stops_on_bad_allowlist(self, make_app):
        # Act / Assert
        with pytest.raises(ValueError, match="MCP_OAUTH_ALLOWLIST"):
            make_app(MCP_OAUTH_ALLOWLIST=[{"key": "a"}])

    def test_off_ignores_settings_and_refuses_every_app(self, make_app):
        # Arrange
        # MCP OAuth off: prod as today, even with a broken phase 2 value
        app = make_app(MCP_OAUTH_ISSUER=None, MCP_OAUTH_ALLOWLIST="broken")
        service = app.extensions["mcp_oauth"]

        # Act / Assert
        with pytest.raises(CimdError) as error:
            service.check_client_id(CLAUDE_CODE)
        assert error.value.code == APP_NOT_ALLOWED


class FakeReply:
    """What requests.get returns, for the download tests: a status and a body."""

    def __init__(self, body=b"", status=200):
        self.status_code, self.body = status, body

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        pass

    def iter_content(self, size):
        stream = io.BytesIO(self.body)
        return iter(lambda: stream.read(size), b"")


@pytest.fixture()
def web(monkeypatch):
    """Replaces requests.get in cimd: records each call and answers with `web.reply`
    (a FakeReply, or an exception to raise)."""
    web = types.SimpleNamespace(calls=[], reply=FakeReply(read_fixture(CHATGPT)))

    def fake_get(url, **kwargs):
        web.calls.append((url, kwargs))
        if isinstance(web.reply, Exception):
            raise web.reply
        return web.reply

    monkeypatch.setattr(cimd.requests, "get", fake_get)
    return web


def refused_reason(call) -> str:
    with pytest.raises(CimdError) as error:
        call()
    assert error.value.code == TRY_AGAIN_LATER
    return error.value.reason


class TestDownloadDocument:
    def test_request(self, web):
        # Act
        document = download_document(CHATGPT, timeout=5, max_bytes=5000)

        # Assert
        assert document == real_document(CHATGPT)
        url, kwargs = web.calls[0]
        assert url == CHATGPT
        assert kwargs["headers"]["User-Agent"] == USER_AGENT
        # A redirect could point anywhere, so it is never followed (card 2.6b)
        assert (kwargs["timeout"], kwargs["allow_redirects"], kwargs["stream"]) == (5, False, True)

    def test_exactly_the_limit_is_accepted(self, web):
        # Arrange
        body = json.dumps({"pad": "x" * (5000 - 11)}).encode()
        web.reply = FakeReply(body)

        # Act / Assert
        assert len(body) == 5000
        assert download_document(CHATGPT, timeout=5, max_bytes=5000) == json.loads(body)

    @pytest.mark.parametrize(
        "reply, text",
        [
            (FakeReply(status=302), "answered with 302"),
            (FakeReply(status=404), "answered with 404"),
            (FakeReply(b"x" * 5001), "over 5000 bytes"),
            (requests.ConnectionError("no route"), "failed"),
            (requests.Timeout("read timed out"), "failed"),
        ],
        ids=["redirect", "status", "size", "connection", "timeout"],
    )
    def test_bad_reply_refused(self, web, reply, text):
        # Arrange
        web.reply = reply

        # Act / Assert
        assert text in refused_reason(
            lambda: download_document(CHATGPT, timeout=5, max_bytes=5000)
        )


class FakeRedis:
    """The few sorted-set commands the fetch limits use, in memory, like one shared Redis."""

    def __init__(self):
        self.sets = {}
        self.down = False

    def pipeline(self, transaction=True):
        return FakePipeline(self)

    def zrem(self, key, member):
        self._check()
        self.sets.get(key, {}).pop(member, None)

    def zadd(self, key, mapping):
        self.sets.setdefault(key, {}).update(mapping)

    def delete(self, key):
        self.sets.pop(key, None)

    def zcard(self, key):
        return len(self.sets.get(key, {}))

    def _check(self):
        if self.down:
            raise redis.exceptions.ConnectionError("Redis is down")


class FakePipeline:
    def __init__(self, fake):
        self.fake = fake
        self.commands = []

    def __getattr__(self, name):
        return lambda *args: self.commands.append((name, args))

    def execute(self):
        self.fake._check()
        results = []
        for name, args in self.commands:
            members = self.fake.sets.setdefault(args[0], {})
            if name == "zremrangebyscore":
                for member, score in list(members.items()):
                    if score <= args[2]:
                        del members[member]
            elif name == "zadd":
                members.update(args[1])
            results.append(len(members))
        return results


@pytest.fixture(params=["fake", "real"])
def redis_backend(request):
    """The fake, and a real Redis when REDIS_SERVICE_URL reaches one (prod image runs)."""
    if request.param == "fake":
        yield FakeRedis()
        return
    url = os.environ.get("REDIS_SERVICE_URL")
    client = redis.StrictRedis.from_url(url) if url else None
    try:
        client.ping()
    except (AttributeError, redis.exceptions.RedisError):
        pytest.skip("no Redis reachable at REDIS_SERVICE_URL")
    yield client
    for key in client.scan_iter("mcp_oauth:cimd_*"):
        client.delete(key)


@pytest.fixture()
def make_service(make_app):
    """A ClientMetadataService on its own app, using the given Redis."""

    def _make_service(redis_client, **settings):
        app = make_app(**settings)
        service = ClientMetadataService()
        service.init_app(app, redis_client)
        return service

    return _make_service


@pytest.fixture()
def downloads(monkeypatch):
    """Replaces the network part: each call returns the real document for its URL."""
    calls = []

    def fake_download(url, **kwargs):
        calls.append(url)
        return real_document(url)

    monkeypatch.setattr(cimd, "download_document", fake_download)
    return calls


class TestFetchDocument:
    @pytest.mark.parametrize(
        "url, key",
        [
            (CLAUDE_CODE, "claude-code"),
            (CHATGPT, "chatgpt"),
            (CODEX, "codex"),
            (VSCODE, "vscode"),
            (CHATGPT_ID, "chatgpt"),
            (CODEX_ID, "codex"),
            (CODEX_ID_LOCAL, "codex"),
            (CLAUDE_WEB, "claude"),
            (COPILOT_CLI, "copilot-cli"),
            (ZED, "zed"),
            (ANTIGRAVITY, "antigravity"),
        ],
    )
    def test_real_documents(self, web, make_service, monkeypatch, url, key):
        # Arrange
        web.reply = FakeReply(read_fixture(url))
        # Records the limits the download gets: the ones /authorize really uses
        seen, real_download = {}, cimd.download_document

        def spy(url, **kwargs):
            seen.update(kwargs)
            return real_download(url, **kwargs)

        monkeypatch.setattr(cimd, "download_document", spy)

        entry = default_allowlist().match(url)

        # Act
        fetched = make_service(FakeRedis()).fetch_document(url, entry.host, "alice")

        # Assert
        assert web.calls[0][0] == url
        assert fetched.document == json.loads(read_fixture(url))
        assert abs(fetched.fetched_at - time.time()) < 5
        assert seen == {"timeout": 5, "max_bytes": 5000}  # cards 2.6c, 2.10e
        # Each real document passes the check (ChatGPT prefers private_key_jwt but also
        # lists none, and lists the jwt-bearer grant, which is ignored)
        validate_document(fetched.document, url)
        # The real URL, {id} forms included, matches its app's entry
        assert entry.key == key
        # Every redirect the document lists is accepted; the apps add a port on loopback
        listed = fetched.document["redirect_uris"]
        for uri in listed:
            sent = uri.replace("://127.0.0.1/", "://127.0.0.1:50123/").replace(
                "://localhost/", "://localhost:50123/"
            )
            assert redirect_uri_allowed(sent, listed, url)

    @pytest.mark.parametrize(
        "body",
        [
            b"not json",
            b"[1, 2]",
            # 4,800 bytes, under the size limit, but too deep for the parser (RecursionError)
            b"[" * 2400 + b"]" * 2400,
            # Not finite: Postgres json refuses them at commit, which would be a 500
            b'{"a": NaN}',
            b'{"a": Infinity}',
            b'{"a": 1e400}',
            # Parses, but too deep to store: the save turned this into a 500
            b'{"a": ' + b"[" * 925 + b"]" * 925 + b"}",
        ],
    )
    def test_not_a_json_object(self, make_service, web, listen, caplog, body):
        # Arrange
        web.reply = FakeReply(body)
        service = listen(make_service(FakeRedis()))

        # Act
        reason = refused_reason(lambda: service.fetch_document(CHATGPT, "chatgpt.com", "alice"))

        # Assert
        # The error page and the fetch-failure alert line, not a 500 (cards 2.6e-f)
        assert "JSON" in reason
        assert "MCP OAuth CIMD fetch failed" in caplog.text

    @pytest.mark.parametrize(
        "url, logged",
        [
            # An app URL we do not list: the log is where it shows up (card 2.3f)
            ("https://claude.ai/oauth/other-client-metadata", True),
            ("https://evil.example/client.json", False),  # not an allowlisted host
        ],
    )
    def test_refused_url_on_allowlisted_host_logged(
        self, make_service, listen, caplog, url, logged
    ):
        # Arrange
        service = listen(make_service(FakeRedis()))

        # Act
        with pytest.raises(CimdError):
            service.check_client_id(url)

        # Assert
        assert (repr(url) in caplog.text) is logged

    def test_host_limit(self, make_service, downloads, redis_backend, listen, caplog):
        # Arrange
        # Two pods sharing one Redis, ten users
        pod_a, pod_b = make_service(redis_backend), listen(make_service(redis_backend))
        for user in range(5):
            pod_a.fetch_document(CHATGPT, "chatgpt.com", f"user-{user}")
        for user in range(5, 10):
            pod_b.fetch_document(
                CODEX, "chatgpt.com", f"user-{user}"
            )  # same host as ChatGPT: one count

        # Act
        with pytest.raises(CimdError) as error:
            pod_b.fetch_document(CHATGPT, "chatgpt.com", "user-10")

        # Assert
        assert "10 per minute" in error.value.reason
        assert (error.value.code, error.value.kind) == (TRY_AGAIN_LATER, LIMIT_HIT)
        assert len(downloads) == 10
        # Our own limit is not a broken app: no line for the fetch-failure alert (card 2.6f)
        assert "MCP OAuth CIMD fetch refused" in caplog.text
        assert "MCP OAuth CIMD fetch failed" not in caplog.text
        # Another host has its own count
        pod_a.fetch_document(CLAUDE_CODE, "claude.ai", "user-10")

    def test_user_limit_checked_before_host_limit(self, make_service, downloads, redis_backend):
        # Arrange
        # One user tries to use up chatgpt.com's shared count (with made-up {id} URLs in
        # real life; any chatgpt.com URL counts the same)
        service = make_service(redis_backend)
        for url in (CHATGPT, CODEX, CHATGPT):
            service.fetch_document(url, "chatgpt.com", "mallory")

        # Act
        reason = refused_reason(lambda: service.fetch_document(CHATGPT, "chatgpt.com", "mallory"))

        # Assert
        assert "3 per minute for one user" in reason
        assert len(downloads) == 3
        # The refused try took no slot of the host count: 7 of chatgpt.com's 10 are left
        for user in range(7):
            service.fetch_document(CHATGPT, "chatgpt.com", f"user-{user}")
        assert "10 per minute" in refused_reason(
            lambda: service.fetch_document(CHATGPT, "chatgpt.com", "eve")
        )

    def test_user_slot_given_back_when_host_limit_refuses(
        self, make_service, downloads, redis_backend
    ):
        # Arrange
        service = make_service(redis_backend)
        host_key = cimd.HOST_COUNT_KEY.format(host="chatgpt.com")
        redis_backend.zadd(host_key, {f"other-{n}": time.time() for n in range(10)})
        for _ in range(3):
            refused_reason(lambda: service.fetch_document(CHATGPT, "chatgpt.com", "alice"))

        # Act
        # The host count clears; alice's three refused tries took none of her own slots
        redis_backend.delete(host_key)
        service.fetch_document(CHATGPT, "chatgpt.com", "alice")

        # Assert
        assert len(downloads) == 1
        assert redis_backend.zcard(cimd.USER_COUNT_KEY.format(user="alice")) == 1

    def test_failed_downloads_count_for_the_user(self, make_service, monkeypatch):
        # Arrange
        # A failed download took a slot of the host's count, so it counts (made-up {id} URLs)
        def failing(url, **kwargs):
            raise CimdError(TRY_AGAIN_LATER, "download failed: 404")

        monkeypatch.setattr(cimd, "download_document", failing)
        service = make_service(FakeRedis())
        for _ in range(3):
            refused_reason(lambda: service.fetch_document(CHATGPT, "chatgpt.com", "mallory"))

        # Act
        reason = refused_reason(lambda: service.fetch_document(CHATGPT, "chatgpt.com", "mallory"))

        # Assert
        assert "3 per minute for one user" in reason

    def test_host_limit_is_a_sliding_minute(self, make_service, downloads, monkeypatch):
        # Arrange
        service = make_service(FakeRedis())
        clock = [1_000_000.0]
        monkeypatch.setattr(time, "time", lambda: clock[0])
        for user in range(10):
            service.fetch_document(CHATGPT, "chatgpt.com", f"user-{user}")

        # Act / Assert
        clock[0] += 30
        # Refused tries are not counted: a steady stream of them must not keep the host
        # over the limit after the minute has passed
        for user in range(10):
            refused_reason(lambda: service.fetch_document(CHATGPT, "chatgpt.com", f"late-{user}"))
        clock[0] += 29  # still inside the minute of the first ten
        refused_reason(lambda: service.fetch_document(CHATGPT, "chatgpt.com", "late-10"))
        clock[0] += 2  # the first ten are now older than 60 s
        service.fetch_document(CHATGPT, "chatgpt.com", "late-11")

    def test_redis_that_never_answers_times_out(
        self, make_app, downloads, listen, caplog, monkeypatch
    ):
        # Arrange
        monkeypatch.setattr(cimd, "REDIS_TIMEOUT_SECONDS", 0.5)
        # Accepts connections (the kernel does, from the backlog) and never answers
        silent = socket.socket()
        silent.bind(("127.0.0.1", 0))
        silent.listen(8)
        app = make_app(REDIS_SERVICE_URL=f"redis://127.0.0.1:{silent.getsockname()[1]}/0")
        service = ClientMetadataService()
        service.init_app(app)  # its own Redis client, as in app.py
        listen(service)
        started = time.monotonic()

        # Act
        try:
            reason = refused_reason(
                lambda: service.fetch_document(CHATGPT, "chatgpt.com", "alice")
            )
        finally:
            silent.close()

        # Assert
        # No in-memory fallback: nothing is downloaded while Redis is down (plan pass 4)
        assert "Redis unavailable" in reason
        assert time.monotonic() - started < 3
        assert downloads == []
        # An outage stops every new sign-in, so it has its own ERROR line for an alert
        alert = "MCP OAuth CIMD Redis unavailable"
        assert [r.levelno for r in caplog.records if alert in r.getMessage()] == [logging.ERROR]
        assert "MCP OAuth CIMD fetch refused" not in caplog.text


class TestValidateDocument:
    # The real documents pass: TestFetchDocument.test_real_documents
    def test_client_id_mismatch(self):
        # Arrange
        # Codex's document served at ChatGPT's URL
        document = real_document(CODEX)

        # Act / Assert
        with pytest.raises(CimdError) as error:
            validate_document(document, CHATGPT)
        assert (error.value.code, error.value.kind) == (
            INVALID_CLIENT_METADATA,
            CLIENT_ID_MISMATCH,
        )

    @pytest.mark.parametrize(
        "change",
        [
            # One case per rule
            {"client_name": " "},
            {"redirect_uris": ["http://localhost/callback", 7]},
            {"token_endpoint_auth_method": None},  # RFC 7591 default: client_secret_basic
            {
                "token_endpoint_auth_method": "private_key_jwt",
                "token_endpoint_auth_methods_supported": ["private_key_jwt"],
            },
            {"response_types": ["token"]},
            {"response_types": "code"},
        ],
    )
    def test_invalid_document(self, change):
        # Arrange
        document = {**real_document(CLAUDE_CODE), **change}
        document = {key: value for key, value in document.items() if value is not None}

        # Act / Assert
        with pytest.raises(CimdError) as error:
            validate_document(document, CLAUDE_CODE)
        assert error.value.code == INVALID_CLIENT_METADATA
        assert error.value.kind is None


class TestRedirectUriAllowed:
    VSCODE_URIS = real_document(VSCODE)["redirect_uris"]
    CLAUDE_CODE_URIS = real_document(CLAUDE_CODE)["redirect_uris"]

    @pytest.mark.parametrize(
        "redirect_uri, allowed",
        [
            # Card 2.10b: any port on a listed loopback URI, but the path must be the same
            ("http://127.0.0.1:51234/", True),
            ("http://127.0.0.1:51234", False),
            ("http://localhost:51234/", False),  # only 127.0.0.1 is listed
            ("https://vscode.dev/redirect", True),
            # Card 2.10f: another host, scheme, path or an extra query is refused
            ("https://vscode.dev/redirect?x=1", False),
            ("https://vscode.dev/redirect/", False),
            ("https://evil.example/redirect", False),
            ("http://vscode.dev/redirect", False),
        ],
    )
    def test_vscode(self, redirect_uri, allowed):
        # Act / Assert
        assert redirect_uri_allowed(redirect_uri, self.VSCODE_URIS, VSCODE) is allowed

    @pytest.mark.parametrize(
        "redirect_uri, allowed",
        [
            ("http://localhost:53122/callback", True),
            ("http://localhost:53122/other", False),
            ("http://localhost:53122/callback?x=1", False),
            ("http://LOCALHOST:53122/callback", False),  # host exactly as listed
            ("http://localhost:0/callback", False),
            # Only ASCII digits: "²" made int() raise (a 500); "٣٣" was read as port 33
            ("http://localhost:\u00b2/callback", False),
            ("http://localhost:\u0663\u0663/callback", False),
            ("http://localhost:" + "1" * 4301 + "/callback", False),
            ("http://localhost:53122@evil.example/callback", False),
            ("cursor://callback", False),  # private-use scheme, our launch choice
            ("http://localhost:53122/callback#x", False),
            ("http://localhost:53122/call back", False),
        ],
    )
    def test_claude_code(self, redirect_uri, allowed):
        # Act / Assert
        assert redirect_uri_allowed(redirect_uri, self.CLAUDE_CODE_URIS, CLAUDE_CODE) is allowed

    @pytest.mark.parametrize(
        "listed, redirect_uri",
        [
            # The document may list it, but CIMD draft 10.2 wants the client_id URL's origin
            ("https://evil.example/callback", "https://evil.example/callback"),
            # Same host with a port is another origin (card 2.7c: no port)
            ("https://claude.ai:8443/callback", "https://claude.ai:8443/callback"),
            # An unclosed "[" makes urlsplit raise; the URI is refused, not a 500
            ("https://[claude.ai/callback", "https://[claude.ai/callback"),
            # No fragment, even when the document lists exactly that URI
            ("https://claude.ai/callback#x", "https://claude.ai/callback#x"),
            # A listed loopback entry with user@ is ignored
            ("http://user@localhost/callback", "http://localhost/callback"),
        ],
    )
    def test_bad_listed_uri_refused(self, listed, redirect_uri):
        # Act / Assert
        assert redirect_uri_allowed(redirect_uri, [listed], CLAUDE_CODE) is False
