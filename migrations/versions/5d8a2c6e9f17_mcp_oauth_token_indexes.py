"""MCP OAuth phase 3: the oauth2token indexes for MCP rows, built without blocking writes

Revision ID: 5d8a2c6e9f17
Revises: 9c1f3e7a2b64
Create Date: 2026-12-08 10:00:01.000000

oauth2token is the gateway's largest table, and a plain CREATE INDEX blocks every insert
into it until it ends. On Postgres both indexes are built with CREATE INDEX CONCURRENTLY,
which cannot run inside a transaction, so they get their own revision (as in 7e4d2a9c5b13).

Both are partial (WHERE grant_id IS NOT NULL): they hold MCP rows only, so they are empty at
first and small later. They serve the refresh token lookup (authlib's refresh_token index
was dropped in fc5e2283de94), and a revoke's delete of a grant's tokens.

Safe to run again after a failure: a valid index is kept, a half-built (invalid) one is
dropped and built again.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "5d8a2c6e9f17"
down_revision: Union[str, None] = "9c1f3e7a2b64"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Index name -> column; the models declare the same (OAuth2Token.__table_args__)
INDEXES = {
    "ix_oauth2token_mcp_grant_id": "grant_id",
    "ix_oauth2token_mcp_refresh_token": "refresh_token",
}
MCP_ROWS = "grant_id IS NOT NULL"


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        # No CONCURRENTLY outside Postgres: plain partial indexes, same end result
        for name, column in INDEXES.items():
            op.create_index(name, "oauth2token", [column], sqlite_where=sa.text(MCP_ROWS))
        return

    with op.get_context().autocommit_block():
        for name, column in INDEXES.items():
            valid = bind.execute(
                sa.text(
                    "SELECT i.indisvalid FROM pg_class c JOIN pg_index i "
                    "ON i.indexrelid = c.oid WHERE c.relname = :name"
                ),
                {"name": name},
            ).scalar()
            if valid:
                continue
            if valid is not None:
                op.execute(f"DROP INDEX CONCURRENTLY {name}")
            op.execute(
                f"CREATE INDEX CONCURRENTLY {name} ON oauth2token ({column}) WHERE {MCP_ROWS}"
            )


def downgrade() -> None:
    # Roll-forward only (G4); this exists for tests, so plain statements are fine.
    for name in INDEXES:
        op.drop_index(name, table_name="oauth2token")
