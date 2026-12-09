"""MCP OAuth phase 2: CIMD client rows

Revision ID: 3b7c9e1d4a52
Revises: f2f57cb2a5b0
Create Date: 2026-12-03 12:57:47.653671

The schema part of phase 2 (card 2.2). It only adds nullable columns and widens one column,
so the code running before it keeps working (staged release, stage 2: one Job runs
`alembic upgrade head` before the new gateway code). The unique index on client_id is built
by the next revision, 7e4d2a9c5b13, without blocking writes.

Phase 3 adds its own tables and columns in its own revision.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "3b7c9e1d4a52"
down_revision: Union[str, None] = "f2f57cb2a5b0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# authlib's VARCHAR(48), set by 8e0d08daa203; the downgrade goes back to it.
OLD_CLIENT_ID_LENGTH = 48

# The longest time API requests wait behind this migration's lock. Every API request reads
# oauth2client; once the migration waits for its lock, requests that come after it queue
# behind it. After 3 s the migration stops with nothing changed and the Job can run it again.
LOCK_TIMEOUT = "3s"


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")

    # oauth2client: client_id becomes text (an app's client_id is its document URL; Claude
    # Code's has 51 characters). VARCHAR to TEXT rewrites neither the table nor its index
    # on Postgres (tested on 14.4), so the lock is short.
    op.alter_column(
        "oauth2client",
        "client_id",
        type_=sa.Text(),
        existing_type=sa.String(length=OLD_CLIENT_ID_LENGTH),
        existing_nullable=True,
    )

    # oauth2client: the last good copy of the app's document and where it came from.
    op.add_column("oauth2client", sa.Column("cimd_document", sa.JSON(), nullable=True))
    op.add_column("oauth2client", sa.Column("cimd_fetched_at", sa.Integer(), nullable=True))
    op.add_column("oauth2client", sa.Column("allowlist_key", sa.String(length=64), nullable=True))


def downgrade() -> None:
    # The plan rolls forward only (G4); this exists for tests. It drops the MCP columns.
    # Postgres refuses it while a client_id is longer than 48 characters.
    op.drop_column("oauth2client", "allowlist_key")
    op.drop_column("oauth2client", "cimd_fetched_at")
    op.drop_column("oauth2client", "cimd_document")

    op.alter_column(
        "oauth2client",
        "client_id",
        type_=sa.String(length=OLD_CLIENT_ID_LENGTH),
        existing_type=sa.Text(),
        existing_nullable=True,
    )
