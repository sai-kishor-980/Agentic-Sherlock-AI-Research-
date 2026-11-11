from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.rbac import EVIDENCE_OPERATOR_ROLES, require_roles
from app.db.session import get_db
from app.models.entities import CustodyEvent, EvidenceItem, User
from app.schemas.evidence import (
    CustodyEventRead,
    EvidenceAuthorizeRequest,
    EvidenceRead,
    EvidenceRegisterLocalRequest,
    IntegrityCheckResponse,
)
from app.services.agent_orchestrator import mark_prior_executions_stale
from app.services.audit_service import record_audit_event
from app.services.case_access import get_authorized_case
from app.services.custody_service import (
    authorize_evidence,
    register_evidence_stream,
    verify_evidence_integrity,
)


router = APIRouter(prefix="/cases/{case_id}/evidence", tags=["evidence"])


@router.post("/upload", response_model=EvidenceRead, status_code=status.HTTP_201_CREATED)
def upload_evidence(
    case_id: str,
    file: UploadFile = File(...),
    declared_type: Optional[str] = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Register evidence uploaded via web client into immutable vault + working copy."""
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    require_roles(current_user.role, EVIDENCE_OPERATOR_ROLES, "upload evidence")
    if not file.filename:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file must have a filename.")

    evidence = register_evidence_stream(
        db,
        case=case,
        actor=current_user,
        filename=file.filename,
        stream=file.file,
        source_kind="web_upload",
        declared_type=declared_type,
    )
    mark_prior_executions_stale(db, case_id=case.id)
    db.commit()
    db.refresh(evidence)
    return evidence


@router.post("/register-local", response_model=EvidenceRead, status_code=status.HTTP_201_CREATED)
def register_local_evidence(
    case_id: str,
    payload: EvidenceRegisterLocalRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Register a local/desktop authorized evidence file without altering the source file."""
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    require_roles(current_user.role, EVIDENCE_OPERATOR_ROLES, "register local evidence")

    src_path = Path(payload.local_path).resolve()
    if not src_path.exists() or not src_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Evidence file not found: {src_path}")

    with open(src_path, "rb") as stream:
        evidence = register_evidence_stream(
            db,
            case=case,
            actor=current_user,
            filename=src_path.name,
            stream=stream,
            source_kind=payload.source_kind,
            declared_type=payload.declared_type,
            original_source_path=str(src_path),
        )
    mark_prior_executions_stale(db, case_id=case.id)
    db.commit()
    db.refresh(evidence)
    return evidence


@router.get("", response_model=list[EvidenceRead])
def list_evidence(
    case_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List registered evidence items for an authorized case."""
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    return list(
        db.execute(
            select(EvidenceItem).where(EvidenceItem.case_id == case.id).order_by(EvidenceItem.registered_at)
        ).scalars().all()
    )


@router.post("/{evidence_id}/verify", response_model=IntegrityCheckResponse)
def verify_evidence(
    case_id: str,
    evidence_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Verify SHA-256 integrity of preserved original evidence and working copy."""
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    evidence = db.get(EvidenceItem, evidence_id)
    if evidence is None or evidence.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")

    result = verify_evidence_integrity(db, evidence=evidence, actor=current_user)
    db.commit()
    return result


@router.post("/{evidence_id}/authorize", response_model=EvidenceRead)
def authorize_evidence_examination(
    case_id: str,
    evidence_id: str,
    payload: EvidenceAuthorizeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Explicitly authorize forensic extraction and optional remote observation transfer."""
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    require_roles(current_user.role, EVIDENCE_OPERATOR_ROLES, "authorize evidence examination")

    evidence = db.get(EvidenceItem, evidence_id)
    if evidence is None or evidence.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")

    authorize_evidence(
        db,
        evidence=evidence,
        actor=current_user,
        examination_authorized=payload.examination_authorized,
        remote_transfer_authorized=payload.remote_transfer_authorized,
        notes=payload.authorization_notes,
    )
    mark_prior_executions_stale(db, case_id=case.id)
    db.commit()
    db.refresh(evidence)
    return evidence


@router.get("/{evidence_id}/custody", response_model=list[CustodyEventRead])
def get_custody_history(
    case_id: str,
    evidence_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Fetch append-only chain of custody and access audit events for an evidence item."""
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    evidence = db.get(EvidenceItem, evidence_id)
    if evidence is None or evidence.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")

    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="evidence.custody_viewed",
        resource_type="evidence",
        resource_id=evidence.id,
    )
    db.commit()
    return list(
        db.execute(
            select(CustodyEvent)
            .where(CustodyEvent.evidence_id == evidence.id)
            .order_by(CustodyEvent.created_at)
        ).scalars().all()
    )
