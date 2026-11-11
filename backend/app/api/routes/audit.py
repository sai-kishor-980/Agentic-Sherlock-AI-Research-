from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.rbac import Role, require_roles
from app.db.session import get_db
from app.models.entities import AuditLog, User
from app.services.case_access import get_authorized_case


router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("/cases/{case_id}")
def get_case_audit_logs(
    case_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve case-scoped audit logs for authorized tenant members or auditors."""
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    rows = db.execute(
        select(AuditLog).where(AuditLog.case_id == case.id).order_by(AuditLog.created_at.desc())
    ).scalars().all()
    return [
        {
            "id": r.id,
            "case_id": r.case_id,
            "actor_id": r.actor_id,
            "actor_role": r.actor_role,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "outcome": r.outcome,
            "metadata": r.metadata_json,
            "created_at": r.created_at,
        }
        for r in rows
    ]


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
        # Platform admin sees platform/org admin actions only, never private case contents
        stmt = stmt.where(AuditLog.case_id.is_(None))
    rows = db.execute(stmt.order_by(AuditLog.created_at.desc()).limit(200)).scalars().all()
    return [
        {
            "id": r.id,
            "organization_id": r.organization_id,
            "case_id": r.case_id,
            "actor_id": r.actor_id,
            "actor_role": r.actor_role,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "outcome": r.outcome,
            "metadata": r.metadata_json,
            "created_at": r.created_at,
        }
        for r in rows
    ]

