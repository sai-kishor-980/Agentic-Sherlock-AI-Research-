from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.entities import InvestigatorChallenge, SISVersion, User
from app.schemas.sis import (
    ChallengeCreate,
    ChallengeRead,
    ChallengeResolveRequest,
    SISApproveRequest,
    SISVersionRead,
)
from app.services.case_access import get_authorized_case
from app.services.sis_service import (
    approve_sis_version,
    build_new_sis_version,
    create_challenge,
    diff_sis_versions,
    resolve_challenge,
    submit_sis_for_review,
)


router = APIRouter(tags=["sis"])


@router.get("/cases/{case_id}/sis", response_model=list[SISVersionRead])
def list_sis_versions(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    rows = db.execute(
        select(SISVersion)
        .where(SISVersion.case_id == case.id, SISVersion.organization_id == case.organization_id)
        .order_by(SISVersion.version_number.desc())
    ).scalars().all()
    return rows


@router.post("/cases/{case_id}/sis/build", response_model=SISVersionRead)
def build_sis(
    case_id: str,
    change_summary: str = Query(default="Investigator-requested SIS synthesis"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    sis = build_new_sis_version(db, case=case, actor=current_user, change_summary=change_summary)
    db.commit()
    db.refresh(sis)
    return sis


@router.get("/cases/{case_id}/sis/diff")
def get_sis_diff(
    case_id: str,
    from_version: int = Query(..., ge=1),
    to_version: int = Query(..., ge=1),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    a = db.execute(
        select(SISVersion).where(SISVersion.case_id == case.id, SISVersion.version_number == from_version)
    ).scalar_one_or_none()
    b = db.execute(
        select(SISVersion).where(SISVersion.case_id == case.id, SISVersion.version_number == to_version)
    ).scalar_one_or_none()
    if a is None or b is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Requested SIS version(s) not found.")
    return diff_sis_versions(a, b)


@router.post("/cases/{case_id}/sis/{sis_id}/submit-review", response_model=SISVersionRead)
def submit_review(
    case_id: str,
    sis_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    sis = db.get(SISVersion, sis_id)
    if sis is None or sis.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SIS version not found.")
    sis = submit_sis_for_review(db, sis=sis, actor=current_user)
    db.commit()
    db.refresh(sis)
    return sis


@router.post("/cases/{case_id}/sis/approve", response_model=SISVersionRead)
def approve_sis(
    case_id: str,
    req: SISApproveRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    sis = db.get(SISVersion, req.sis_version_id)
    if sis is None or sis.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SIS version not found.")
    sis = approve_sis_version(db, sis=sis, actor=current_user, force_partial=req.force_partial)
    db.commit()
    db.refresh(sis)
    return sis


@router.get("/cases/{case_id}/challenges", response_model=list[ChallengeRead])
def list_challenges(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    return db.execute(
        select(InvestigatorChallenge)
        .where(InvestigatorChallenge.case_id == case.id, InvestigatorChallenge.organization_id == case.organization_id)
        .order_by(InvestigatorChallenge.created_at.desc())
    ).scalars().all()


@router.post("/cases/{case_id}/challenges", response_model=ChallengeRead, status_code=status.HTTP_201_CREATED)
def raise_challenge(
    case_id: str,
    req: ChallengeCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_challenge=True)
    sis = db.get(SISVersion, req.sis_version_id)
    if sis is None or sis.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SIS version not found.")
    ch = create_challenge(
        db,
        case=case,
        sis=sis,
        actor=current_user,
        target_claim_id=req.target_claim_id,
        challenge_reason=req.challenge_reason,
        alternative_hypothesis=req.alternative_hypothesis or "",
    )
    db.commit()
    db.refresh(ch)
    return ch


@router.post("/cases/{case_id}/challenges/{challenge_id}/resolve", response_model=ChallengeRead)
def resolve_case_challenge(
    case_id: str,
    challenge_id: str,
    req: ChallengeResolveRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    ch = db.get(InvestigatorChallenge, challenge_id)
    if ch is None or ch.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Challenge not found.")
    ch = resolve_challenge(db, challenge=ch, actor=current_user, new_status=req.status, resolution_notes=req.resolution_notes)
    db.commit()
    db.refresh(ch)
    return ch

