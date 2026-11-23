"""Phase 1/2/3 schema hardening: vault envelope custody, per-org audit ledger, JWT version, correlation epistemics, batching & report hashes.

Revision ID: 0002_phase1_phase2_hardening
Revises: 0001_initial_schema
Create Date: 2026-11-11
"""
from __future__ import annotations

from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "0002_phase1_phase2_hardening"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _existing_columns(insp: sa.Inspector, table: str) -> set[str]:
    if not insp.has_table(table):
        return set()
    return {col["name"] for col in insp.get_columns(table)}


def _existing_uniques(insp: sa.Inspector, table: str) -> set[str]:
    if not insp.has_table(table):
        return set()
    return {uc.get("name") for uc in insp.get_unique_constraints(table) if uc.get("name")}


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    # 1. users.token_version
    u_cols = _existing_columns(insp, "users")
    if "token_version" not in u_cols:
        with op.batch_alter_table("users") as batch:
            batch.add_column(sa.Column("token_version", sa.Integer(), nullable=False, server_default="1"))

    # 2. evidence_items vault & multi-hash fields
    e_cols = _existing_columns(insp, "evidence_items")
    e_additions = [
        ("additional_hashes", sa.Column("additional_hashes", sa.JSON(), nullable=False, server_default="{}")),
        ("is_encrypted_at_rest", sa.Column("is_encrypted_at_rest", sa.Boolean(), nullable=False, server_default=sa.false())),
        ("vault_key_id", sa.Column("vault_key_id", sa.String(64), nullable=True)),
        ("wrapped_dek", sa.Column("wrapped_dek", sa.Text(), nullable=True)),
        ("ciphertext_sha256", sa.Column("ciphertext_sha256", sa.String(64), nullable=True)),
        ("vault_hmac", sa.Column("vault_hmac", sa.String(64), nullable=True)),
    ]
    missing_e = [(name, col) for name, col in e_additions if name not in e_cols]
    if missing_e:
        with op.batch_alter_table("evidence_items") as batch:
            for _, col in missing_e:
                batch.add_column(col)

    # 3. audit_logs hash-chain & sync state
    a_cols = _existing_columns(insp, "audit_logs")
    a_uniques = _existing_uniques(insp, "audit_logs")
    a_additions = [
        ("sequence_number", sa.Column("sequence_number", sa.Integer(), nullable=False, server_default="1")),
        ("previous_hash", sa.Column("previous_hash", sa.String(64), nullable=False, server_default="0" * 64)),
        ("row_hash", sa.Column("row_hash", sa.String(64), nullable=False, server_default="")),
        ("hmac_signature", sa.Column("hmac_signature", sa.String(64), nullable=False, server_default="")),
        ("ledger_sync_state", sa.Column("ledger_sync_state", sa.String(32), nullable=False, server_default="SYNCED")),
    ]
    missing_a = [(name, col) for name, col in a_additions if name not in a_cols]
    if missing_a:
        with op.batch_alter_table("audit_logs") as batch:
            for _, col in missing_a:
                batch.add_column(col)

        # Backfill distinct sequence_numbers per organization_id before adding unique constraint
        rows = bind.execute(
            sa.text("SELECT id, organization_id FROM audit_logs ORDER BY organization_id ASC, created_at ASC, id ASC")
        ).fetchall()
        counters: dict[str, int] = {}
        for row_id, org_id in rows:
            seq = counters.get(org_id, 0) + 1
            counters[org_id] = seq
            bind.execute(
                sa.text("UPDATE audit_logs SET sequence_number = :seq WHERE id = :id"),
                {"seq": seq, "id": row_id},
            )

    if "uq_audit_org_seq" not in a_uniques and insp.has_table("audit_logs"):
        with op.batch_alter_table("audit_logs") as batch:
            batch.create_unique_constraint("uq_audit_org_seq", ["organization_id", "sequence_number"])

    # 4. agent_executions Pre-SIS barrier & batch manifest
    ae_cols = _existing_columns(insp, "agent_executions")
    ae_additions = [
        ("investigation_run_id", sa.Column("investigation_run_id", sa.String(64), nullable=True)),
        ("evidence_version_hash", sa.Column("evidence_version_hash", sa.String(64), nullable=True)),
        ("batch_manifest", sa.Column("batch_manifest", sa.JSON(), nullable=False, server_default="{}")),
    ]
    missing_ae = [(name, col) for name, col in ae_additions if name not in ae_cols]
    if missing_ae:
        with op.batch_alter_table("agent_executions") as batch:
            for _, col in missing_ae:
                batch.add_column(col)

    # 5. correlation_links epistemic fields
    c_cols = _existing_columns(insp, "correlation_links")
    c_additions = [
        ("epistemic_label", sa.Column("epistemic_label", sa.String(40), nullable=False, server_default="AMBIGUOUS_UNKNOWN")),
        ("uncertainty_score", sa.Column("uncertainty_score", sa.Float(), nullable=False, server_default="0.5")),
        ("matching_method", sa.Column("matching_method", sa.String(64), nullable=False, server_default="UNSPECIFIED")),
        ("missing_factors", sa.Column("missing_factors", sa.JSON(), nullable=False, server_default="[]")),
    ]
    missing_c = [(name, col) for name, col in c_additions if name not in c_cols]
    if missing_c:
        with op.batch_alter_table("correlation_links") as batch:
            for _, col in missing_c:
                batch.add_column(col)

    # 6. report_snapshots post-render hashes & manifest
    r_cols = _existing_columns(insp, "report_snapshots")
    r_additions = [
        ("json_hash", sa.Column("json_hash", sa.String(64), nullable=True)),
        ("pdf_hash", sa.Column("pdf_hash", sa.String(64), nullable=True)),
        ("manifest_path", sa.Column("manifest_path", sa.Text(), nullable=True)),
    ]
    missing_r = [(name, col) for name, col in r_additions if name not in r_cols]
    if missing_r:
        with op.batch_alter_table("report_snapshots") as batch:
            for _, col in missing_r:
                batch.add_column(col)


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    for table, cols in [
        ("report_snapshots", ["manifest_path", "pdf_hash", "json_hash"]),
        ("correlation_links", ["missing_factors", "matching_method", "uncertainty_score", "epistemic_label"]),
        ("agent_executions", ["batch_manifest", "evidence_version_hash", "investigation_run_id"]),
    ]:
        existing = _existing_columns(insp, table)
        drop_cols = [c for c in cols if c in existing]
        if drop_cols:
            with op.batch_alter_table(table) as batch:
                for c in drop_cols:
                    batch.drop_column(c)

    if insp.has_table("audit_logs"):
        a_uniques = _existing_uniques(insp, "audit_logs")
        a_cols = _existing_columns(insp, "audit_logs")
        with op.batch_alter_table("audit_logs") as batch:
            if "uq_audit_org_seq" in a_uniques:
                batch.drop_constraint("uq_audit_org_seq", type_="unique")
            for c in ["ledger_sync_state", "hmac_signature", "row_hash", "previous_hash", "sequence_number"]:
                if c in a_cols:
                    batch.drop_column(c)

    e_cols = _existing_columns(insp, "evidence_items")
    drop_e = [
        c
        for c in ["vault_hmac", "ciphertext_sha256", "wrapped_dek", "vault_key_id", "is_encrypted_at_rest", "additional_hashes"]
        if c in e_cols
    ]
    if drop_e:
        with op.batch_alter_table("evidence_items") as batch:
            for c in drop_e:
                batch.drop_column(c)

    if "token_version" in _existing_columns(insp, "users"):
        with op.batch_alter_table("users") as batch:
            batch.drop_column("token_version")

