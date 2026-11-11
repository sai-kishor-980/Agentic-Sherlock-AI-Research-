from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.rbac import (
    CASE_CREATOR_ROLES,
    Role,
    ensure_not_platform_admin_on_private_evidence,
    require_roles,
)
from app.db.session import get_db
from app.models.entities import Case, CaseMembership, User
from app.schemas.case import (
    CaseCreate,
    CaseMembershipGrant,
    CaseMembershipRead,
    CaseRead,
    CaseUpdateProvider,
)
from app.services.audit_service import record_audit_event
from app.services.case_access import get_authorized_case


router = APIRouter(prefix="/cases", tags=["cases"])


@router.post("", response_model=CaseRead, status_code=status.HTTP_201_CREATED)
def create_case(
    payload: CaseCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create an investigation case strictly scoped to the caller's organization."""
    ensure_not_platform_admin_on_private_evidence(current_user.role)
    require_roles(current_user.role, CASE_CREATOR_ROLES, "create case")

    existing = db.execute(
        select(Case).where(
            Case.organization_id == current_user.organization_id,
            Case.case_number == payload.case_number,
        )
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Case number already exists in organization.")

    case = Case(
        organization_id=current_user.organization_id,
        case_number=payload.case_number,
        title=payload.title,
        description=payload.description,
        scenario_type=payload.scenario_type,
        selected_inference_provider=payload.selected_inference_provider,
        created_by_id=current_user.id,
    )
    db.add(case)
    db.flush()
    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="case.create",
        resource_type="case",
        resource_id=case.id,
        metadata={"case_number": case.case_number, "scenario_type": case.scenario_type.value},
    )
    db.commit()
    db.refresh(case)
    return case


@router.get("", response_model=list[CaseRead])
def list_cases(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List cases accessible to the caller (platform_admin blocked from private case evidence)."""
    ensure_not_platform_admin_on_private_evidence(current_user.role)

    if current_user.role == Role.EXTERNAL_COLLABORATOR:
        now = datetime.now(timezone.utc)
        memberships = db.execute(
            select(CaseMembership).where(
                CaseMembership.user_id == current_user.id,
                CaseMembership.revoked_at.is_(None),
            )
        ).scalars().all()
        valid_ids = [
            m.case_id
            for m in memberships
            if m.expires_at is None
            or (m.expires_at.replace(tzinfo=timezone.utc) if m.expires_at.tzinfo is None else m.expires_at) > now
        ]
        if not valid_ids:
            return []
        return list(db.execute(select(Case).where(Case.id.in_(valid_ids)).order_by(Case.created_at.desc())).scalars().all())

    return list(
        db.execute(
            select(Case)
            .where(Case.organization_id == current_user.organization_id)
            .order_by(Case.created_at.desc())
        ).scalars().all()
    )


@router.get("/{case_id}", response_model=CaseRead)
def get_case(
    case_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Fetch case metadata with tenant & external collaborator enforcement."""
    return get_authorized_case(db, case_id=case_id, user=current_user)


@router.patch("/{case_id}/inference-provider", response_model=CaseRead)
def select_inference_provider(
    case_id: str,
    payload: CaseUpdateProvider,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Explicitly select the inference provider for this case (never auto-switched)."""
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    require_roles(current_user.role, {Role.ORG_ADMIN, Role.LEAD_INVESTIGATOR, Role.INVESTIGATOR}, "select inference provider")

    previous = case.selected_inference_provider.value
    case.selected_inference_provider = payload.selected_inference_provider
    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="case.inference_provider_updated",
        resource_type="case",
        resource_id=case.id,
        metadata={"previous": previous, "selected": payload.selected_inference_provider.value},
    )
    db.commit()
    db.refresh(case)
    return case


@router.post("/{case_id}/memberships", response_model=CaseMembershipRead, status_code=status.HTTP_201_CREATED)
def grant_case_membership(
    case_id: str,
    payload: CaseMembershipGrant,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Grant explicit, scoped, revocable case access (used for external collaborators)."""
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    require_roles(current_user.role, {Role.ORG_ADMIN, Role.LEAD_INVESTIGATOR}, "grant case membership")

    target_user = db.get(User, payload.user_id)
    if target_user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target user not found.")
    if target_user.role == Role.PLATFORM_ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot grant private case access to platform_admin.")

    existing = db.execute(
        select(CaseMembership).where(
            CaseMembership.case_id == case.id,
            CaseMembership.user_id == target_user.id,
        )
    ).scalar_one_or_none()
    if existing:
        existing.scope = payload.scope
        existing.can_export_reports = payload.can_export_reports
        existing.can_challenge = payload.can_challenge
        existing.expires_at = payload.expires_at
        existing.revoked_at = None
        existing.granted_by_id = current_user.id
        membership = existing
    else:
        membership = CaseMembership(
            case_id=case.id,
            user_id=target_user.id,
            granted_by_id=current_user.id,
            scope=payload.scope,
            can_export_reports=payload.can_export_reports,
            can_challenge=payload.can_challenge,
            expires_at=payload.expires_at,
        )
        db.add(membership)
    db.flush()
    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="case.membership.grant",
        resource_type="case_membership",
        resource_id=membership.id,
        metadata={"target_user_id": target_user.id, "scope": payload.scope},
    )
    db.commit()
    db.refresh(membership)
    return membership


@router.get("/{case_id}/memberships", response_model=list[CaseMembershipRead])
def list_case_memberships(
    case_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List explicit case memberships."""
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    return list(db.execute(select(CaseMembership).where(CaseMembership.case_id == case.id)).scalars().all())


@router.post("/{case_id}/memberships/{membership_id}/revoke", response_model=CaseMembershipRead)
def revoke_case_membership(
    case_id: str,
    membership_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Revoke an external collaborator or scoped case grant immediately."""
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    require_roles(current_user.role, {Role.ORG_ADMIN, Role.LEAD_INVESTIGATOR}, "revoke case membership")
    membership = db.get(CaseMembership, membership_id)
    if membership is None or membership.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case membership not found.")
    membership.revoked_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="case.membership.revoke",
        resource_type="case_membership",
        resource_id=membership.id,
    )
    db.commit()
    db.refresh(membership)
    return membership

