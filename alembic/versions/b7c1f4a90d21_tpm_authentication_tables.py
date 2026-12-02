"""Accounts, TPM devices and events for the redesigned authority.

Additive only: the previous users, devices and audit_logs tables are not
modified. Tables the server already created at startup are skipped.

Revision ID: b7c1f4a90d21
Revises: aacf3f7beb17
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b7c1f4a90d21"
down_revision: Union[str, None] = "aacf3f7beb17"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())

    if "accounts" not in existing:
        op.create_table(
            "accounts",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("salt", sa.String(), nullable=False),
            sa.Column("commitment", sa.Text(), nullable=False),
            sa.Column("created_at", sa.DateTime()),
            sa.Column("updated_at", sa.DateTime()),
        )
        op.create_index("ix_accounts_user_id", "accounts", ["user_id"], unique=True)

    if "tpm_devices" not in existing:
        op.create_table(
            "tpm_devices",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("account_id", sa.Integer(), sa.ForeignKey("accounts.id"), nullable=False),
            sa.Column("device_id", sa.String(), nullable=False),
            sa.Column("label", sa.String(), nullable=False),
            sa.Column("public_area", sa.Text(), nullable=False),
            sa.Column("pcr_baseline", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(), nullable=False),
            sa.Column("created_at", sa.DateTime()),
            sa.Column("last_seen", sa.DateTime()),
            sa.UniqueConstraint("account_id", "device_id"),
        )
        op.create_index("ix_tpm_devices_account_id", "tpm_devices", ["account_id"])
        op.create_index("ix_tpm_devices_device_id", "tpm_devices", ["device_id"])

    if "auth_events" not in existing:
        op.create_table(
            "auth_events",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("event", sa.String(), nullable=False),
            sa.Column("success", sa.Boolean(), nullable=False),
            sa.Column("reason", sa.String()),
            sa.Column("latency_ms", sa.Float()),
            sa.Column("created_at", sa.DateTime()),
        )
        op.create_index("ix_auth_events_user_id", "auth_events", ["user_id"])


def downgrade() -> None:
    op.drop_table("auth_events")
    op.drop_table("tpm_devices")
    op.drop_table("accounts")
