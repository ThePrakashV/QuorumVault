"""Accounts, sessions, vaults, boxes and events."""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None


def _link(column: str, target: str, kind) -> sa.Column:
    return sa.Column(column, kind, sa.ForeignKey(target, ondelete="CASCADE"),
                     nullable=False, index=True)


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("username", sa.String(32), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(200), nullable=False),
        sa.Column("public_key", sa.Text),
        sa.Column("created", sa.BigInteger, nullable=False))
    op.create_table(
        "sessions",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        _link("user_id", "users.id", sa.Integer),
        sa.Column("expires", sa.BigInteger, nullable=False))
    op.create_table(
        "login_failures",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("address", sa.String(64), nullable=False, index=True),
        sa.Column("username", sa.String(32), nullable=False),
        sa.Column("time", sa.BigInteger, nullable=False))
    op.create_table(
        "vaults",
        sa.Column("id", sa.String(32), primary_key=True),
        _link("owner_id", "users.id", sa.Integer),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("vault_id", sa.String(16), nullable=False),
        sa.Column("epoch", sa.Integer, nullable=False),
        sa.Column("bytes_used", sa.BigInteger, nullable=False),
        sa.Column("created", sa.BigInteger, nullable=False))
    op.create_table(
        "boxes",
        sa.Column("id", sa.String(32), primary_key=True),
        _link("stored_vault_id", "vaults.id", sa.String(32)),
        _link("guardian_id", "users.id", sa.Integer),
        sa.Column("received", sa.BigInteger))
    op.create_table(
        "vault_events",
        sa.Column("id", sa.Integer, primary_key=True),
        _link("stored_vault_id", "vaults.id", sa.String(32)),
        sa.Column("username", sa.String(32), nullable=False),
        sa.Column("event", sa.String(40), nullable=False),
        sa.Column("time", sa.BigInteger, nullable=False))


def downgrade() -> None:
    for table in ("vault_events", "boxes", "vaults", "login_failures", "sessions", "users"):
        op.drop_table(table)
