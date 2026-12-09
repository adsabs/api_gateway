"""MCP OAuth phase 2: the unique index on oauth2client.client_id, built without blocking writes

Revision ID: 7e4d2a9c5b13
Revises: 3b7c9e1d4a52
Create Date: 2026-12-03 12:58:18.554568

The index part of phase 2 (card 2.2b). oauth2client grows with every website visitor, and a
plain CREATE INDEX blocks every insert into it until it ends. On Postgres the index is built
with CREATE INDEX CONCURRENTLY, which lets reads and writes go on but cannot run inside a
transaction, so it gets its own revision. The same Job runs both revisions
(`alembic upgrade head`). Phase 3 adds its own indexes in its own revision.

Safe to run again after a failure: a valid index is kept, a half-built (invalid) one is
dropped and built again. The unique index is built under a temporary name and then replaces
the old index in one short transaction.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "7e4d2a9c5b13"
down_revision: Union[str, None] = "3b7c9e1d4a52"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# authlib's index name on oauth2client.client_id (8e0d08daa203), kept for the unique index.
CLIENT_ID_INDEX = "ix_oauth2client_client_id"
UNIQUE_CLIENT_ID_INDEX = "ix_oauth2client_client_id_unique"

# The same limit as 3b7c9e1d4a52: the index swap waits at most this long for its lock.
LOCK_TIMEOUT = "3s"


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        # No CONCURRENTLY outside Postgres: plain indexes, same end result
        op.drop_index(CLIENT_ID_INDEX, table_name="oauth2client")
        op.create_index(CLIENT_ID_INDEX, "oauth2client", ["client_id"], unique=True)
        return

    with op.get_context().autocommit_block():
        _build_unique_concurrently(bind)

    # Back in a transaction: the unique index takes the old index's name. Short, but
    # DROP INDEX needs an exclusive lock on oauth2client, so it waits at most 3 s. This and
    # Alembic's version update commit together, so a failure here leaves a clean retry.
    op.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")
    op.execute(f"DROP INDEX {CLIENT_ID_INDEX}")
    op.execute(f"ALTER INDEX {UNIQUE_CLIENT_ID_INDEX} RENAME TO {CLIENT_ID_INDEX}")


def _build_unique_concurrently(bind) -> None:
    """Builds the unique index with CREATE INDEX CONCURRENTLY, unless a valid one exists.

    A failed concurrent build (for example a duplicate client_id inserted during the
    build) leaves an invalid index behind; it is dropped and built again.
    """
    valid = bind.execute(
        sa.text(
            "SELECT i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid "
            "WHERE c.relname = :name"
        ),
        {"name": UNIQUE_CLIENT_ID_INDEX},
    ).scalar()
    if valid:
        return
    if valid is not None:
        op.execute(f"DROP INDEX CONCURRENTLY {UNIQUE_CLIENT_ID_INDEX}")
    op.execute(
        f"CREATE UNIQUE INDEX CONCURRENTLY {UNIQUE_CLIENT_ID_INDEX} ON oauth2client (client_id)"
    )


def downgrade() -> None:
    # Roll-forward only (G4); this exists for tests, so plain statements are fine.
    op.drop_index(CLIENT_ID_INDEX, table_name="oauth2client")
    op.create_index(CLIENT_ID_INDEX, "oauth2client", ["client_id"], unique=False)
