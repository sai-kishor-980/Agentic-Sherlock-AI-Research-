from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.rbac import (
    CASE_CREATOR_ROLES,
    EVIDENCE_OPERATOR_ROLES,
    Role,
    ensure_not_platform_admin_on_private_evidence,
    require_roles,
)
from app.db.session import get_db
from app.models.entities import Case, CaseMembership, EvidenceItem, ReportSnapshot, ScenarioType, User
from app.schemas.case import (
    CaseCreate, 
    CaseMembershipGrant,
    CaseMembershipRead,
    CaseRead,
    CaseUpdateProvider,
    CaseVaultLockRequest,
    CaseVaultUnlockRequest,
    PortfolioStatsRead,
)
from app.services.agent_orchestrator import mark_prior_executions_stale
from app.services.audit_service import record_audit_event, require_intact_audit_chain
from app.services.case_access import get_authorized_case
from app.services.custody_service import authorize_evidence
from app.services.event_bus import event_bus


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
    require_intact_audit_chain(db, organization_id=current_user.organization_id, operation_name="case.create")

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


@router.get("/stats", response_model=PortfolioStatsRead)
def get_portfolio_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return aggregate tenant portfolio statistics without exposing case internals."""
    accessible_cases = list_cases(current_user=current_user, db=db)
    case_ids = [c.id for c in accessible_cases]
    total_cases = len(accessible_cases)
    open_cases = sum(1 for c in accessible_cases if c.status.upper() == "OPEN")
    vault_locked_cases = sum(1 for c in accessible_cases if bool(c.vault_locked))
    unidentified_cases = sum(
        1
        for c in accessible_cases
        if (c.scenario_type.value if isinstance(c.scenario_type, ScenarioType) else str(c.scenario_type))
        == ScenarioType.UNIDENTIFIED.value
    )
    identified_cases = max(0, total_cases - unidentified_cases)

    if case_ids:
        total_evidence = int(
            db.execute(
                select(func.count(EvidenceItem.id)).where(EvidenceItem.case_id.in_(case_ids))
            ).scalar_one()
            or 0
        )
        total_reports = int(
            db.execute(
                select(func.count(ReportSnapshot.id)).where(ReportSnapshot.case_id.in_(case_ids))
            ).scalar_one()
            or 0
        )
    else:
        total_evidence = 0
        total_reports = 0

    return PortfolioStatsRead(
        total_cases=total_cases,
        open_cases=open_cases,
        vault_locked_cases=vault_locked_cases,
        identified_scenario_cases=identified_cases,
        unidentified_scenario_cases=unidentified_cases,
        total_evidence_items=total_evidence,
        total_reports_generated=total_reports,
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


@router.post("/{case_id}/lock-vault", response_model=CaseRead)
def lock_case_vault(
    case_id: str,
    payload: CaseVaultLockRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Seal case evidence uploads and authorize evidence examination for full H-MACFR execution."""
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    require_intact_audit_chain(db, organization_id=case.organization_id, operation_name="case.vault.lock")
    require_roles(current_user.role, EVIDENCE_OPERATOR_ROLES, "lock case evidence vault")

    items = list(db.execute(select(EvidenceItem).where(EvidenceItem.case_id == case.id)).scalars().all())
    if not items:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Upload at least one evidence artifact before locking the evidence vault.",
        )

    auth_changed = False
    for item in items:
        need_exam = bool(payload.authorize_examination and not item.examination_authorized)
        need_remote = bool(payload.authorize_remote_transfer and not item.remote_transfer_authorized)
        if need_exam or need_remote:
            authorize_evidence(
                db,
                evidence=item,
                actor=current_user,
                examination_authorized=bool(payload.authorize_examination),
                remote_transfer_authorized=bool(payload.authorize_remote_transfer),
                notes=payload.notes or "",
            )
            auth_changed = True

    if auth_changed:
        mark_prior_executions_stale(db, case_id=case.id)

    case.vault_locked = True
    case.vault_locked_at = datetime.now(timezone.utc)
    case.vault_locked_by_id = current_user.id
    case.vault_unlock_reason = None

    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="case.vault.lock",
        resource_type="case",
        resource_id=case.id,
        metadata={
            "evidence_count": len(items),
            "authorize_examination": payload.authorize_examination,
            "authorize_remote_transfer": payload.authorize_remote_transfer,
            "notes": payload.notes,
        },
    )
    db.commit()
    db.refresh(case)
    event_bus.publish(case.id, "case.vault_locked", {"case_id": case.id, "evidence_count": len(items)})
    return case


@router.post("/{case_id}/unlock-vault", response_model=CaseRead)
def unlock_case_vault(
    case_id: str,
    payload: CaseVaultUnlockRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Reopen a sealed case evidence vault with a mandatory audited rationale."""
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    require_intact_audit_chain(db, organization_id=case.organization_id, operation_name="case.vault.unlock")
    require_roles(current_user.role, {Role.ORG_ADMIN, Role.LEAD_INVESTIGATOR}, "unlock case evidence vault")

    case.vault_locked = False
    case.vault_unlock_reason = payload.reason.strip()
    mark_prior_executions_stale(db, case_id=case.id)

    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="case.vault.unlock",
        resource_type="case",
        resource_id=case.id,
        metadata={"reason": case.vault_unlock_reason},
    )
    db.commit()
    db.refresh(case)
    event_bus.publish(case.id, "case.vault_unlocked", {"case_id": case.id, "reason": case.vault_unlock_reason})
    return case


