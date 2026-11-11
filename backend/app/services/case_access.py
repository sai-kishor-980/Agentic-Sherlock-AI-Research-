from datetime import datetime, timezone
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import (
    Role,
    TENANT_CASE_READ_ROLES,
    ensure_not_platform_admin_on_private_evidence,
)
from app.models.entities import Case, CaseMembership, User


def get_authorized_case(
    db: Session,
    *,
    case_id: str,
    user: User,
    require_write: bool = False,
    require_export: bool = False,
    require_challenge: bool = False,
) -> Case:
    """
    Resolve a Case while strictly enforcing:
    1. Platform administrators have no automatic access to private case evidence.
    2. Tenant isolation (`user.organization_id == case.organization_id`) for internal roles.
    3. Explicit, active, non-expired, non-revoked CaseMembership for external collaborators.
    """
    ensure_not_platform_admin_on_private_evidence(user.role)

    case = db.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")

    if user.role == Role.EXTERNAL_COLLABORATOR:
        membership = db.execute(
            select(CaseMembership).where(
                CaseMembership.case_id == case.id,
                CaseMembership.user_id == user.id,
                CaseMembership.revoked_at.is_(None),
            )
        ).scalar_one_or_none()
        if membership is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="External collaborator lacks an active grant for this case.",
            )
        if membership.expires_at is not None:
            expires_at = membership.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= datetime.now(timezone.utc):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="External collaborator case grant has expired.",
                )
        if require_write and membership.scope == "read_only":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="External collaborator grant is read-only.",
            )
        if require_export and not membership.can_export_reports:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="External collaborator grant does not permit report export.",
            )
        if require_challenge and not membership.can_challenge:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="External collaborator grant does not permit raising challenges.",
            )
        return case

    if user.organization_id != case.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-tenant case access denied.",
        )

    if user.role not in TENANT_CASE_READ_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{user.role.value}' cannot access case resources.",
        )

    if require_write and user.role == Role.CASE_AUDITOR:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Case auditors have read-only access.",
        )

    return case

