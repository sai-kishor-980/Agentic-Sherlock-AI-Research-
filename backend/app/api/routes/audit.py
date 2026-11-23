"""Audit inspection, hash-chain/HMAC verification, and crash-tail reconciliation routes."""

from __future__ import annotations

from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.rbac import Role, require_roles
from app.db.session import get_db
from app.models.entities import AuditLog, User
from app.services.audit_service import reconcile_audit_mirror, verify_audit_chain
from app.services.case_access import get_authorized_case

router = APIRouter(prefix="/audit", tags=["audit"])


def _serialize_audit_row(r: AuditLog) -> dict:
    return {
        "id": r.id,
        "organization_id": r.organization_id,
        "sequence_number": r.sequence_number,
        "case_id": r.case_id,
        "actor_id": r.actor_id,
        "actor_role": r.actor_role,
        "action": r.action,
        "resource_type": r.resource_type,
        "resource_id": r.resource_id,
        "outcome": r.outcome,
        "metadata": r.metadata_json,
        "previous_hash": r.previous_hash,
        "row_hash": r.row_hash,
        "hmac_signature": r.hmac_signature,
        "ledger_sync_state": r.ledger_sync_state,
        "created_at": r.created_at,
    }


@router.get("/cases/{case_id}")
def get_case_audit_logs(
    case_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve case-scoped audit logs for authorized tenant members or auditors (safe read-only preserved)."""
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    rows = db.execute(
        select(AuditLog)
        .where(AuditLog.case_id == case.id)
        .order_by(AuditLog.sequence_number.desc(), AuditLog.created_at.desc())
    ).scalars().all()
    return [_serialize_audit_row(r) for r in rows]


@router.get("/organization")
def get_organization_audit_logs(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List organization audit logs (Org Admin, Lead Investigator, or Case Auditor)."""
    require_roles(
        current_user.role,
        {Role.ORG_ADMIN, Role.LEAD_INVESTIGATOR, Role.CASE_AUDITOR, Role.PLATFORM_ADMIN},
        "view audit logs",
    )
    stmt = select(AuditLog)
    if current_user.role != Role.PLATFORM_ADMIN:
        stmt = stmt.where(AuditLog.organization_id == current_user.organization_id)
    else:
        stmt = stmt.where(AuditLog.case_id.is_(None))
    rows = db.execute(
        stmt.order_by(AuditLog.sequence_number.desc(), AuditLog.created_at.desc()).limit(200)
    ).scalars().all()
    return [_serialize_audit_row(r) for r in rows]


@router.get("/verify")
def verify_audit_ledger(
    organization_id: Optional[str] = Query(default=None),
    check_ledger_file: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Verify hash-chain, HMAC signatures, and secondary JSONL mirror integrity (safe read-only even during tamper)."""
    require_roles(
        current_user.role,
        {
            Role.ORG_ADMIN,
            Role.LEAD_INVESTIGATOR,
            Role.INVESTIGATOR,
            Role.CASE_AUDITOR,
            Role.REVIEWER,
            Role.PLATFORM_ADMIN,
        },
        "verify audit ledger",
    )
    target_org = current_user.organization_id
    if current_user.role == Role.PLATFORM_ADMIN:
        target_org = organization_id
    return verify_audit_chain(
        db,
        organization_id=target_org,
        check_ledger_file=check_ledger_file,
    )


@router.post("/reconcile")
def reconcile_audit_ledger_mirror(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Safely flush lagging PENDING_MIRROR rows and trim incomplete trailing crash lines (Admin only)."""
    require_roles(
        current_user.role,
        {Role.ORG_ADMIN, Role.PLATFORM_ADMIN},
        "reconcile audit mirror",
    )
    target_org = None if current_user.role == Role.PLATFORM_ADMIN else current_user.organization_id
    return reconcile_audit_mirror(db, organization_id=target_org)
