"""Requests to open a vault, and what each guardian decided."""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"


def _link(column: str, target: str, kind) -> sa.Column:
    return sa.Column(column, kind, sa.ForeignKey(target, ondelete="CASCADE"),
                     nullable=False, index=True)


def upgrade() -> None:
    op.create_table(
        "open_requests",
        sa.Column("id", sa.String(32), primary_key=True),
        _link("stored_vault_id", "vaults.id", sa.String(32)),
        _link("requester_id", "users.id", sa.Integer),
        sa.Column("key_digest", sa.String(64), nullable=False),
        sa.Column("reason", sa.String(300), nullable=False),
        sa.Column("created", sa.BigInteger, nullable=False),
        sa.Column("expires", sa.BigInteger, nullable=False),
        sa.UniqueConstraint("stored_vault_id", "requester_id", name="one_request_per_person"))
    op.create_table(
        "decisions",
        sa.Column("id", sa.Integer, primary_key=True),
        _link("request_id", "open_requests.id", sa.String(32)),
        _link("guardian_id", "users.id", sa.Integer),
        sa.Column("approved", sa.Boolean, nullable=False),
        sa.Column("boxes", sa.Text, nullable=False),
        sa.Column("time", sa.BigInteger, nullable=False),
        sa.UniqueConstraint("request_id", "guardian_id", name="one_decision_per_guardian"))


def downgrade() -> None:
    op.drop_table("decisions")
    op.drop_table("open_requests")
