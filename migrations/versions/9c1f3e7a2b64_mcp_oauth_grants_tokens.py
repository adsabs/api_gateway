"""MCP OAuth phase 3: grants, codes, consent requests and the MCP token columns

Revision ID: 9c1f3e7a2b64
Revises: 7e4d2a9c5b13
Create Date: 2026-12-08 10:00:00.000000

The schema part of phase 3. Three new tables, and nullable columns on oauth2token, so the
phase 2 code keeps working while it runs. The two oauth2token indexes are built by the next
revision, 5d8a2c6e9f17, without blocking writes.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "9c1f3e7a2b64"
down_revision: Union[str, None] = "7e4d2a9c5b13"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# The same limit as 3b7c9e1d4a52: every API request reads oauth2token, so the ADD COLUMN
# lock waits at most 3 s; then the migration stops with nothing changed and can run again.
LOCK_TIMEOUT = "3s"


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")

    # One user's approval of one app (card 3.6a)
    op.create_table(
        "mcp_grant",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.String(), nullable=False),
        sa.Column("client_id", sa.Text(), nullable=False),
        sa.Column("scope", sa.Text(), nullable=False),
        sa.Column("approved_at", sa.Integer(), nullable=False),
        sa.Column("revoked_at", sa.Integer(), nullable=True),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["user.fs_uniquifier"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "client_id", name="uq_mcp_grant_user_client"),
    )

    # The one-time codes (card 3.6b): authlib's code columns, plus the grant
    op.create_table(
        "oauth2code",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("code", sa.String(length=120), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.String(), nullable=False),
        sa.Column("grant_id", sa.Integer(), nullable=False),
        sa.Column("grant_generation", sa.Integer(), nullable=False),
        sa.Column("redirect_uri", sa.Text(), nullable=True),
        sa.Column("response_type", sa.Text(), nullable=True),
        sa.Column("scope", sa.Text(), nullable=True),
        sa.Column("nonce", sa.Text(), nullable=True),
        sa.Column("auth_time", sa.Integer(), nullable=False),
        sa.Column("acr", sa.Text(), nullable=True),
        sa.Column("amr", sa.Text(), nullable=True),
        sa.Column("code_challenge", sa.Text(), nullable=True),
        sa.Column("code_challenge_method", sa.String(length=48), nullable=True),
        sa.ForeignKeyConstraint(["grant_id"], ["mcp_grant.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("code"),
    )

    # Sign-in requests waiting for Allow or Deny (card 3.4e)
    op.create_table(
        "mcp_consent_request",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(), nullable=False),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("csrf_token", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    # oauth2token: the MCP columns, NULL on every existing row. Nullable with no default,
    # so Postgres changes only the catalog: no table rewrite.
    op.add_column("oauth2token", sa.Column("audience", sa.Text(), nullable=True))
    op.add_column("oauth2token", sa.Column("grant_id", sa.Integer(), nullable=True))
    op.add_column("oauth2token", sa.Column("grant_generation", sa.Integer(), nullable=True))
    op.add_column("oauth2token", sa.Column("chain_id", sa.String(length=64), nullable=True))
    op.add_column("oauth2token", sa.Column("chain_ends_at", sa.Integer(), nullable=True))


def downgrade() -> None:
    # The plan rolls forward only (G4); this exists for tests. It drops every MCP row: an
    # MCP token left in oauth2token would turn into a plain token once its columns are gone.
    op.execute("DELETE FROM oauth2token WHERE grant_id IS NOT NULL")
    op.drop_column("oauth2token", "chain_ends_at")
    op.drop_column("oauth2token", "chain_id")
    op.drop_column("oauth2token", "grant_generation")
    op.drop_column("oauth2token", "grant_id")
    op.drop_column("oauth2token", "audience")
    op.drop_table("mcp_consent_request")
    op.drop_table("oauth2code")
    op.drop_table("mcp_grant")
