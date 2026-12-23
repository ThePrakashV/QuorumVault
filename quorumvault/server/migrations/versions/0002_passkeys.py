"""Passkeys, unfinished steps, and accounts without password login."""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"


def _user(nullable: bool = False, index: bool = True) -> sa.Column:
    return sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"),
                     nullable=nullable, index=index)


def upgrade() -> None:
    op.add_column("users", sa.Column("password_login", sa.Boolean, nullable=False,
                                     server_default=sa.true()))
    op.create_table(
        "passkeys",
        sa.Column("id", sa.Integer, primary_key=True),
        _user(),
        sa.Column("credential_id", sa.Text, nullable=False, unique=True),
        sa.Column("public_key", sa.LargeBinary, nullable=False),
        sa.Column("sign_count", sa.BigInteger, nullable=False),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("created", sa.BigInteger, nullable=False),
        sa.Column("last_used", sa.BigInteger))
    op.create_table(
        "pending",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("data", sa.String(200), nullable=False, index=True),
        _user(nullable=True, index=False),
        sa.Column("address", sa.String(64), nullable=False, index=True),
        sa.Column("expires", sa.BigInteger, nullable=False))


def downgrade() -> None:
    op.drop_table("pending")
    op.drop_table("passkeys")
    op.drop_column("users", "password_login")
