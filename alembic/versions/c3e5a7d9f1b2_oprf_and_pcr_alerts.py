"""OPRF key-derivation marker on accounts, and the PCR alert table.

Additive only. Rows that exist already get kdf "pbkdf2": those users must
set up again, because the browser now derives the secret through the OPRF.
Things the server already created at startup are skipped.

Revision ID: c3e5a7d9f1b2
Revises: b7c1f4a90d21
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c3e5a7d9f1b2"
down_revision: Union[str, None] = "b7c1f4a90d21"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if "kdf" not in {column["name"] for column in inspector.get_columns("accounts")}:
        op.add_column("accounts", sa.Column("kdf", sa.String(), nullable=False,
                                            server_default="pbkdf2"))

    if "device_alerts" not in set(inspector.get_table_names()):
        op.create_table(
            "device_alerts",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("device_id", sa.String(), nullable=False),
            sa.Column("changed_pcrs", sa.JSON(), nullable=False),
            sa.Column("reported_pcrs", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime()),
            sa.Column("released_at", sa.DateTime()),
            sa.Column("released_by", sa.String()),
        )
        op.create_index("ix_device_alerts_user_id", "device_alerts", ["user_id"])
        op.create_index("ix_device_alerts_device_id", "device_alerts", ["device_id"])


def downgrade() -> None:
    op.drop_index("ix_device_alerts_device_id", table_name="device_alerts")
    op.drop_index("ix_device_alerts_user_id", table_name="device_alerts")
    op.drop_table("device_alerts")
    op.drop_column("accounts", "kdf")
