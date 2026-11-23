"""Add case-level evidence vault lock and automated scenario identification columns.

Revision ID: 0003_vault_lock_and_scenario_id
Revises: 0002_phase1_phase2_hardening
Create Date: 2026-11-12
"""
from __future__ import annotations

from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "0003_vault_lock_and_scenario_id"
down_revision: Union[str, None] = "0002_phase1_phase2_hardening"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _existing_columns(insp: sa.Inspector, table: str) -> set[str]:
    if not insp.has_table(table):
        return set()
    return {col["name"] for col in insp.get_columns(table)}


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = _existing_columns(insp, "cases")

    additions = [
        ("vault_locked", sa.Column("vault_locked", sa.Boolean(), nullable=False, server_default=sa.false())),
        ("vault_locked_at", sa.Column("vault_locked_at", sa.DateTime(timezone=True), nullable=True)),
        ("vault_locked_by_id", sa.Column("vault_locked_by_id", sa.String(36), nullable=True)),
        ("vault_unlock_reason", sa.Column("vault_unlock_reason", sa.Text(), nullable=True)),
        ("identified_scenario_confidence", sa.Column("identified_scenario_confidence", sa.Float(), nullable=True)),
        ("scenario_identification_rationale", sa.Column("scenario_identification_rationale", sa.Text(), nullable=True)),
    ]
    missing = [col for name, col in additions if name not in cols]
    if missing:
        with op.batch_alter_table("cases") as batch:
            for col in missing:
                batch.add_column(col)


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = _existing_columns(insp, "cases")
    drops = [
        name
        for name in [
            "scenario_identification_rationale",
            "identified_scenario_confidence",
            "vault_unlock_reason",
            "vault_locked_by_id",
            "vault_locked_at",
            "vault_locked",
        ]
        if name in cols
    ]
    if drops:
        with op.batch_alter_table("cases") as batch:
            for name in drops:
                batch.drop_column(name)

