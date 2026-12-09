import logging
import time

import pytest
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Query

from apigateway import extensions
from apigateway.cimd import (
    INVALID_CLIENT_METADATA,
    INVALID_REDIRECT_URI,
    TRY_AGAIN_LATER,
    CimdError,
)
from apigateway.models import OAuth2Client
from apigateway.tests.testhelper_cimd_documents import (
    CHATGPT,
    CLAUDE_CODE,
    CODEX,
    real_document,
)


@pytest.fixture(autouse=True)
def session(fresh_session):
    return fresh_session


@pytest.fixture()
def stored(cimd_service, fake_downloads):
    """Stores an app's row as /authorize would, with its real document."""

    def _stored(url, **columns):
        entry = cimd_service.check_client_id(url)
        fetched = cimd_service.fetch_document(url, entry.host, user_key="alice")
        client = extensions.client_metadata_service.store_document(url, entry, fetched)
        for name, value in columns.items():
            setattr(client, name, value)
        extensions.db.session.commit()
        return client

    return _stored


class TestStoreDocument:
    def test_first_store_inserts_shared_row(self, stored):
        # Act
        client = stored(CHATGPT)

        # Assert
        assert client.user_id is None  # shared by every user of the app
        assert client.allowlist_key == "chatgpt"
        assert client.cimd_document == real_document(CHATGPT)

    @staticmethod
    def update_misses(monkeypatch, times):
        """Query.update finds no row the first `times` calls, as if another pod inserted the
        row right after each of our updates. Returns the list of calls."""
        real_update = Query.update
        calls = []

        def update(query, values, **kwargs):
            calls.append(1)
            return 0 if len(calls) <= times else real_update(query, values, **kwargs)

        monkeypatch.setattr(Query, "update", update)
        return calls

    def test_row_inserted_by_another_pod_meanwhile_is_updated(
        self, stored, fake_downloads, monkeypatch
    ):
        # Arrange
        # Our update finds no row (another pod inserts it right after), so our insert hits
        # the unique index; we must update that row instead of failing
        stored(CLAUDE_CODE)
        calls = self.update_misses(monkeypatch, 1)
        fake_downloads.documents[CLAUDE_CODE] = {
            **real_document(CLAUDE_CODE),
            "redirect_uris": ["http://localhost/callback"],
        }

        # Act
        client = stored(CLAUDE_CODE)

        # Assert
        assert len(calls) == 2
        assert OAuth2Client.query.filter_by(client_id=CLAUDE_CODE).count() == 1
        assert client.cimd_document["redirect_uris"] == ["http://localhost/callback"]

    def test_second_conflict_is_raised(self, stored, monkeypatch):
        # Arrange
        # One retry only: a second conflict in a row goes up as an error, with nothing
        # half-written (the session was rolled back)
        stored(CLAUDE_CODE)
        calls = self.update_misses(monkeypatch, 2)

        # Act / Assert
        with pytest.raises(IntegrityError):
            stored(CLAUDE_CODE)
        assert len(calls) == 2
        assert OAuth2Client.query.filter_by(client_id=CLAUDE_CODE).count() == 1


class TestClientForAuthorize:
    def authorize(self, cimd_service, url, redirect_uri=None):
        # By default a redirect_uri the app's real document lists
        redirect_uri = redirect_uri or real_document(url)["redirect_uris"][0]
        entry = cimd_service.check_client_id(url)
        return extensions.client_metadata_service.client_for_authorize(
            url, entry, redirect_uri, user_key="bob"
        )

    def test_no_row_downloads_and_stores(self, cimd_service, fake_downloads):
        # Act
        client = self.authorize(cimd_service, CODEX)

        # Assert
        assert fake_downloads.calls == [CODEX]
        assert fake_downloads.users == ["bob"]  # the download counts against this user
        assert client.allowlist_key == "codex"

    @pytest.mark.parametrize(
        "columns, downloads",
        [
            ({}, []),  # a fresh copy skips the download
            ({"cimd_fetched_at": int(time.time()) - 301}, [CODEX]),  # max-age 300 passed
            ({"allowlist_key": "chatgpt"}, [CODEX]),  # the URL now has another entry
        ],
    )
    def test_stored_copy(self, cimd_service, fake_downloads, stored, columns, downloads):
        # Arrange
        row_id = stored(CODEX, **columns).id
        fake_downloads.calls.clear()

        # Act
        client = self.authorize(cimd_service, CODEX)

        # Assert: a new download updates the same row
        assert fake_downloads.calls == downloads
        assert client.id == row_id and OAuth2Client.query.count() == 1
        assert client.cimd_copy_is_fresh() and client.allowlist_key == "codex"

    def test_download_runs_with_no_database_connection_held(
        self, app, cimd_service, fake_downloads, monkeypatch
    ):
        # Arrange
        # Card 2.8a: the download (up to 5 s) runs outside any open transaction
        held = []
        engine = extensions.db.engine
        on_checkout = lambda *args: held.append(1)  # noqa: E731
        on_checkin = lambda *args: held.pop() if held else None  # noqa: E731
        event.listen(engine, "checkout", on_checkout)
        event.listen(engine, "checkin", on_checkin)
        real_fetch = fake_downloads.fetch
        during_download = []

        def fetch(client_id, host, user_key):
            during_download.append(len(held))
            return real_fetch(client_id, host, user_key)

        monkeypatch.setattr(cimd_service, "fetch_document", fetch)
        try:
            # Act
            self.authorize(cimd_service, CLAUDE_CODE)
        finally:
            event.remove(engine, "checkout", on_checkout)
            event.remove(engine, "checkin", on_checkin)

        # Assert
        assert during_download == [0]

    def assert_refused_and_logged(self, cimd_service, caplog, text):
        with pytest.raises(CimdError) as error:
            self.authorize(cimd_service, CODEX)
        assert error.value.code == INVALID_CLIENT_METADATA
        assert any(r.levelno == logging.ERROR and text in r.getMessage() for r in caplog.records)

    @pytest.mark.parametrize(
        "document, text",
        [
            (real_document(CHATGPT), "client_id mismatch"),
            ({**real_document(CODEX), "response_types": ["token"]}, "document invalid"),
        ],
        ids=["mismatch", "invalid"],
    )
    def test_bad_document_keeps_old_copy(
        self, cimd_service, fake_downloads, stored, listen, caplog, document, text
    ):
        # Arrange
        # Card 2.7a / plan Q6b: an operator decides; a bad download leaves the old copy as it
        # was. The copy is 10 minutes old: the stale-copy fallback is for a failed download,
        # not for a bad document
        fetched_at = int(time.time()) - 600
        stored(CODEX, cimd_fetched_at=fetched_at)
        fake_downloads.documents[CODEX] = document
        listen(cimd_service)

        # Act / Assert
        self.assert_refused_and_logged(cimd_service, caplog, text)
        assert OAuth2Client.query.filter_by(client_id=CODEX).one().cimd_fetched_at == fetched_at

    @pytest.mark.parametrize("reason", ["fetch limit: host", "timeout"])
    def test_refused_download_uses_copy_under_an_hour_old(
        self, cimd_service, fake_downloads, stored, reason
    ):
        # Arrange
        # Plan Q6b (changed 2026-12-07): many users at once when the copy expires, or an
        # app host that is down, must not stop new sign-ins
        fetched_at = int(time.time()) - 3599
        row_id = stored(CODEX, cimd_fetched_at=fetched_at).id
        fake_downloads.calls.clear()
        fake_downloads.fail = CimdError(TRY_AGAIN_LATER, reason)

        # Act
        client = self.authorize(cimd_service, CODEX)

        # Assert: a download was tried; the old copy serves and is not renewed
        assert fake_downloads.calls == [CODEX]
        assert client.id == row_id and client.cimd_fetched_at == fetched_at

    def test_refused_download_with_copy_over_an_hour_old(
        self, cimd_service, fake_downloads, stored
    ):
        # Arrange
        stored(CODEX, cimd_fetched_at=int(time.time()) - 3601)
        fake_downloads.fail = CimdError(TRY_AGAIN_LATER, "timeout")

        # Act
        with pytest.raises(CimdError) as error:
            self.authorize(cimd_service, CODEX)

        # Assert: this sign-in stops; the last copy stays
        assert error.value.code == TRY_AGAIN_LATER

    @pytest.mark.parametrize(
        "fetched_at, fail, downloads, code",
        [
            (1000, None, [CODEX], INVALID_REDIRECT_URI),
            (None, None, [], INVALID_REDIRECT_URI),
            # The redirect may be new in the app's document: the download error stands
            (
                int(time.time()) - 600,
                CimdError(TRY_AGAIN_LATER, "fetch limit: host"),
                [CODEX],
                TRY_AGAIN_LATER,
            ),
        ],
        ids=["old-copy", "fresh-copy", "stale-copy-fallback"],
    )
    def test_unlisted_redirect_refused(
        self, cimd_service, fake_downloads, stored, fetched_at, fail, downloads, code
    ):
        # Arrange
        # With an old copy (1000) the plan's order is validate, redirect check, store: a
        # refused redirect_uri leaves the old copy as it was. A fresh copy (None) is checked
        # without a download. A copy under 1 hour old that serves because the download was
        # refused does not list it either.
        columns = {"cimd_fetched_at": fetched_at} if fetched_at else {}
        before = stored(CODEX, **columns).cimd_fetched_at
        fake_downloads.calls.clear()
        fake_downloads.fail = fail

        # Act
        with pytest.raises(CimdError) as error:
            self.authorize(cimd_service, CODEX, "http://127.0.0.1/other")

        # Assert
        assert error.value.code == code
        assert fake_downloads.calls == downloads
        assert OAuth2Client.query.filter_by(client_id=CODEX).one().cimd_fetched_at == before
