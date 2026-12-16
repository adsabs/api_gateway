"""MCP OAuth phase 2: which app is asking (CIMD, Client ID Metadata Documents).

An MCP app's client_id is the URL of a small JSON document the app publishes. This module
checks that URL against our allowlist and downloads the document. The URL must match an
allowlist entry exactly, so the download can only reach the few app hosts listed there, over
HTTPS with their certificate checked: that is what keeps it away from our own network (SSRF).
Nothing here touches the database, so callers can download outside an open transaction.
Everything is off while MCP_OAUTH_ISSUER is unset.

This module imports only apigateway.exceptions, so any module can import it first. The service
that uses it (ClientMetadataService, with Redis and the settings) is in services.py.
"""

import json
import logging
import math
import re
from dataclasses import dataclass
from typing import Tuple
from urllib.parse import urlsplit

import requests

from apigateway.exceptions import CimdError

# Fixed error codes. The sign-in error page on scixplorer.org gets only one of these, never
# free text (card 2.4e); the log keeps the exact reason.
INVALID_CLIENT_ID = "invalid_client_id"  # missing, too long or not an https URL
APP_NOT_ALLOWED = "app_not_allowed"  # an https URL that no allowlist entry matches
TRY_AGAIN_LATER = "try_again_later"  # download failed, a fetch limit was hit or Redis down
INVALID_CLIENT_METADATA = "invalid_client_metadata"  # the app's document breaks a rule
INVALID_REDIRECT_URI = "invalid_redirect_uri"  # redirect_uri missing or not one listed
# Phase 3: authlib refused the request before it knew the redirect_uri, so the app is not
# told; and an Allow or Deny for a consent request that is unknown, used or expired
INVALID_REQUEST = "invalid_request"
CONSENT_EXPIRED = "consent_expired"

# CimdError kinds: which log line a refusal gets (card 2.6f)
LIMIT_HIT = "limit_hit"
REDIS_DOWN = "redis_down"
CLIENT_ID_MISMATCH = "client_id_mismatch"

# Hosts a loopback redirect may name: a program on the user's own computer (plan Q3a: the
# host must match as listed, so localhost never stands in for 127.0.0.1).
LOOPBACK_HOSTS = ("localhost", "127.0.0.1")

# Real client_id URLs have 51 to 59 characters. Longer ones are refused before matching.
MAX_CLIENT_ID_LENGTH = 512
# Deepest nesting of objects and lists in a document; the real ones use 2
MAX_NESTING = 32

# "{id}" in an allowlist path stands for one path segment of these characters.
ID_PLACEHOLDER = "{id}"
ID_SEGMENT = "[A-Za-z0-9_-]+"

# How long a downloaded copy is used for new sign-ins: a fixed 5 minutes for every app. The
# apps' own cache headers are not read (they ranged from 0 s to 1 hour on 2026-12-07).
COPY_FRESH_SECONDS = 300
# If the download for an older copy is refused (limit) or fails, a copy younger than this
# still serves the sign-in (plan Q6b, changed 2026-12-07): many users arriving together when
# the copy expires, or an app host that is down, do not stop new sign-ins.
STALE_COPY_SECONDS = 3600

# Redis keys for the two fetch limits.
HOST_COUNT_KEY = "mcp_oauth:cimd_fetches:{host}"
USER_COUNT_KEY = "mcp_oauth:cimd_user_fetches:{user}"
# Both limits count the downloads of the last this many seconds (a sliding minute).
FETCH_WINDOW_SECONDS = 60
# Sent with every download, so app owners can see who fetches their document.
USER_AGENT = "SciX-API-Gateway-CIMD/1.0 (+https://scixplorer.org)"
# Socket timeout of the Redis calls behind the fetch limits. Without it, a Redis that
# accepts the connection but does not answer keeps /oauth/authorize waiting with no end.
REDIS_TIMEOUT_SECONDS = 1


@dataclass(frozen=True)
class AllowlistEntry:
    """One app that may sign in: its key, exact host, path patterns and our name for it."""

    key: str
    host: str
    paths: Tuple[str, ...]
    # Shown on the consent page (plan Q7a: the app's own client_name proves nothing)
    name: str
    reserved_ids: Tuple[str, ...] = ()


@dataclass(frozen=True)
class FetchedDocument:
    """A downloaded document, parsed but not yet validated (validation is card 2.7)."""

    document: dict
    fetched_at: int  # Unix seconds


class Allowlist:
    """Finds the one allowlist entry for a client_id URL.

    Each entry path becomes one pattern for the whole URL, https://<host><path>, and the URL
    must match it from its first to its last character. So a URL with anything the plan
    refuses (card 2.4: a query, a fragment, a port, a user name, uppercase letters outside
    an {id} segment, "..", another host) cannot match. An {id} listed in the entry's
    reserved_ids never matches, so Codex's /oauth/codex/client.json is never read as
    ChatGPT's /oauth/{id}/client.json (card 2.3e), whatever the order in the config.
    """

    def __init__(self, entries: Tuple[AllowlistEntry, ...]):
        self.hosts = {entry.host for entry in entries}
        self._rules = []
        for entry in entries:
            for path in entry.paths:
                url = f"https://{entry.host}{path}"
                regex = re.compile(
                    f"(?P<id>{ID_SEGMENT})".join(
                        re.escape(part) for part in url.split(ID_PLACEHOLDER)
                    )
                )
                self._rules.append((entry, regex, ID_PLACEHOLDER in path))

    def match(self, client_id: str) -> AllowlistEntry | None:
        """The entry whose pattern matches the whole URL, or None."""
        for entry, regex, has_id in self._rules:
            found = regex.fullmatch(client_id)
            if found and not (has_id and found.group("id") in entry.reserved_ids):
                return entry
        return None


def parse_allowlist(raw) -> Tuple[AllowlistEntry, ...]:
    """Turns the MCP_OAUTH_ALLOWLIST setting into entries, or raises ValueError.

    Start-up calls this (ClientMetadataService.init_app). Only the shape is checked: each
    entry needs a key, a host, a list of paths and a name (phase 3), and no key may be used
    twice. The list is written in config.py and BeeHive sets none, so a typo inside a value
    only makes that app's sign-in fail, which dev and QA show (simplified 2026-12-07, user).
    """
    try:
        entries = tuple(
            AllowlistEntry(
                item["key"],
                item["host"],
                tuple(item["paths"]),
                item["name"],
                tuple(item.get("reserved_ids", ())),
            )
            for item in raw
        )
    except (TypeError, KeyError) as error:
        raise ValueError(
            f"MCP_OAUTH_ALLOWLIST: each entry needs key, host, paths and name, got {raw!r}"
        ) from error
    keys = [entry.key for entry in entries]
    if len(set(keys)) != len(keys):
        raise ValueError(f"MCP_OAUTH_ALLOWLIST: a key is used twice, got {raw!r}")
    return entries


def check_client_id_url(client_id, allowlist: Allowlist, log: logging.Logger) -> AllowlistEntry:
    """Checks the client_id URL before any login or download (cards 2.3 and 2.4).

    Returns the matching allowlist entry, or raises CimdError with INVALID_CLIENT_ID or
    APP_NOT_ALLOWED. A refused URL on an allowlisted host is logged to `log` (the
    service's logger), so the URL of an app we do not list yet shows up in the gateway log.
    """
    if not client_id.startswith("https://"):
        raise CimdError(INVALID_CLIENT_ID, "client_id is not an https URL")
    if len(client_id) > MAX_CLIENT_ID_LENGTH:
        raise CimdError(INVALID_CLIENT_ID, "client_id is too long")
    entry = allowlist.match(client_id)
    if entry is None:
        if _host_of(client_id) in allowlist.hosts:
            # %r escapes control characters, so the value cannot forge log lines
            log.warning("MCP OAuth: refused client_id on an allowlisted host: %r", client_id)
        raise CimdError(APP_NOT_ALLOWED, "client_id matches no allowlist entry")
    return entry


def _host_of(client_id: str) -> str:
    """The lowercase host of a client_id, or "" if there is none. Only used for logging."""
    try:
        return (urlsplit(client_id).hostname or "").lower()
    except ValueError:
        return ""


def download_document(url: str, *, timeout: float, max_bytes: int) -> dict:
    """Downloads the app's document (card 2.6) and returns it as a parsed JSON object.

    `url` must already have passed check_client_id_url, so it names an allowlisted host over
    HTTPS; requests checks the host's certificate. A redirect is never followed (it could
    point anywhere). `timeout` limits the connect and each read. A new connection each time,
    nothing pooled. Raises CimdError(TRY_AGAIN_LATER) on any failure, also when the body,
    after any decompression, is over max_bytes or is not a JSON object.
    """
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    try:
        # stream=True: the body is read in pieces, so the size limit stops a large one early
        with requests.get(
            url, headers=headers, timeout=timeout, allow_redirects=False, stream=True
        ) as response:
            if response.status_code != 200:
                raise CimdError(TRY_AGAIN_LATER, f"document answered with {response.status_code}")
            body = b""
            for chunk in response.iter_content(1024):
                body += chunk
                if len(body) > max_bytes:
                    raise CimdError(TRY_AGAIN_LATER, f"document is over {max_bytes} bytes")
    except requests.RequestException as error:
        raise CimdError(TRY_AGAIN_LATER, f"download of {url} failed: {error!r}")
    try:
        # NaN, Infinity and numbers too large for a float (1e400) are refused here: Postgres
        # json refuses them at commit, which would turn the sign-in into a 500
        document = json.loads(
            body.decode("utf-8"), parse_constant=_finite_float, parse_float=_finite_float
        )
    # RecursionError: deeply nested JSON (for example 2,400 "[") fits in the size limit
    # but is more nesting than the parser can handle. It must fail like any bad body.
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise CimdError(TRY_AGAIN_LATER, f"document is not JSON: {error}")
    if not isinstance(document, dict):
        raise CimdError(TRY_AGAIN_LATER, "document is not a JSON object")
    # The parser allows about 930 levels, but storing the copy needs more stack than parsing,
    # so a document just under that limit would turn the save into a 500
    if _nesting(document) > MAX_NESTING:
        raise CimdError(TRY_AGAIN_LATER, "document JSON is nested too deeply")
    return document


def _nesting(document: dict) -> int:
    """How deep objects and lists nest in a parsed document, counted without recursion."""
    deepest, todo = 0, [(document, 1)]
    while todo:
        value, depth = todo.pop()
        if isinstance(value, (dict, list)):
            deepest = max(deepest, depth)
            items = value.values() if isinstance(value, dict) else value
            todo.extend((item, depth + 1) for item in items)
    return deepest


def _finite_float(text: str) -> float:
    """A JSON number or constant as a float; ValueError if it is not finite."""
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"{text} is not a finite number")
    return value


def validate_document(document: dict, client_id: str) -> None:
    """Checks a downloaded document against the request (card 2.7a-b, plan step 6).

    Raises CimdError(INVALID_CLIENT_METADATA), with kind CLIENT_ID_MISMATCH when the document
    names another client_id (an alert; it revokes nothing on its own, plan Q6b). Unknown fields and
    grant types we do not use (ChatGPT's jwt-bearer) are ignored. The redirect_uri of the
    request is checked separately (redirect_uri_allowed), also for a stored copy.
    """

    def refuse(reason):
        raise CimdError(INVALID_CLIENT_METADATA, reason)

    if document.get("client_id") != client_id:
        raise CimdError(
            INVALID_CLIENT_METADATA,
            f"document client_id {document.get('client_id')!r}",
            kind=CLIENT_ID_MISMATCH,
        )
    name = document.get("client_name")
    if not (isinstance(name, str) and name.strip()):
        refuse("document has no client_name")
    uris = document.get("redirect_uris")
    if not (isinstance(uris, list) and uris and all(isinstance(uri, str) for uri in uris)):
        refuse("document has no list of redirect_uris")
    # "none" must be allowed: as the preferred method, or in the list of supported ones
    # (ChatGPT prefers private_key_jwt and also lists none). With neither, RFC 7591's default
    # is client_secret_basic, which a CIMD app cannot use.
    methods = [document.get("token_endpoint_auth_method")]
    supported = document.get("token_endpoint_auth_methods_supported")
    if isinstance(supported, list):
        methods += supported
    if "none" not in methods:
        refuse("document does not allow token_endpoint_auth_method none")
    response_types = document.get("response_types")
    if not (isinstance(response_types, list) and "code" in response_types):
        refuse("document response_types does not contain code")


def redirect_uri_allowed(redirect_uri, listed_uris, client_id: str) -> bool:
    """True if the request's redirect_uri is one the document lists (card 2.7c-d, plan Q3).

    HTTPS: exactly a listed URI, and the same origin as the client_id URL (https, same host,
    no port; CIMD draft 10.2). Loopback (http://localhost or http://127.0.0.1): host exactly
    as listed, any port, the same path and query. Nothing else: no plain http elsewhere, no
    fragment, no private-use scheme such as cursor:// (our launch choice).
    """
    # No fragment, even when the document lists one (authlib checks only at registration)
    if "#" in redirect_uri:
        return False
    if redirect_uri.startswith("https://"):
        return redirect_uri in listed_uris and _same_origin(redirect_uri, client_id)
    requested = _split_loopback(redirect_uri)
    if requested is None:
        return False
    return any(
        listed is not None and listed[0::2] == requested[0::2]
        for listed in (_split_loopback(uri) for uri in listed_uris)
    )


def _same_origin(redirect_uri: str, client_id: str) -> bool:
    """https, the same host as the client_id URL, no port and no user:password@."""
    try:
        redirect_netloc = urlsplit(redirect_uri).netloc
        client_netloc = urlsplit(client_id).netloc
    except ValueError:
        return False
    # The client_id matched the allowlist, so its netloc is the bare host: equal means no
    # port and no user:password@ in the redirect either
    return redirect_netloc == client_netloc


def _split_loopback(uri: str) -> Tuple[str, str, str] | None:
    """(host, port, path-and-query) of an http loopback URI, or None for any other URI.

    The host is compared as written: urlsplit would lowercase it, and plan Q3a wants it
    exactly as listed. The port may be any number or absent; it is not compared.
    """
    if not uri.startswith("http://"):
        return None
    rest = uri.removeprefix("http://")
    cut = min([i for i in (rest.find("/"), rest.find("?")) if i >= 0], default=len(rest))
    netloc, path_and_query = rest[:cut], rest[cut:]
    host, has_port, port = netloc.partition(":")
    if host not in LOOPBACK_HOSTS:
        return None
    # ASCII digits only: str.isdigit() also takes "²" or Arabic-Indic digits, which int()
    # refuses (a 500) or reads as a different port
    if has_port and not (re.fullmatch("[0-9]{1,5}", port) and 0 < int(port) <= 65535):
        return None
    return host, port, path_and_query
