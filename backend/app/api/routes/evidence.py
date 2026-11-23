from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.core.rbac import EVIDENCE_OPERATOR_ROLES, Role, require_roles
from app.core.vault_crypto import VaultConfigurationError, load_vault_keyring
from app.db.session import get_db
from app.models.entities import CustodyEvent, EvidenceItem, User
from app.schemas.evidence import (
    CustodyEventRead,
    EvidenceAuthorizeRequest,
    EvidenceRead,
    EvidenceRegisterLocalRequest,
    IntegrityCheckResponse,
    VaultKeyRotateRequest,
)
from app.services.agent_orchestrator import mark_prior_executions_stale
from app.services.audit_service import record_audit_event, require_intact_audit_chain
from app.services.case_access import get_authorized_case
from app.services.custody_service import (
    authorize_evidence,
    register_evidence_stream,
    rotate_organization_vault_keys,
    verify_evidence_integrity,
)


router = APIRouter(prefix="/cases/{case_id}/evidence", tags=["evidence"])
vault_router = APIRouter(prefix="/vault", tags=["vault"])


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
    require_intact_audit_chain(db, organization_id=case.organization_id, operation_name="evidence.upload")
    if case.vault_locked:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence vault is locked. Reopen the vault with an audit rationale before uploading additional evidence.",
        )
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
    require_intact_audit_chain(db, organization_id=case.organization_id, operation_name="evidence.register_local")
    if case.vault_locked:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence vault is locked. Reopen the vault with an audit rationale before registering additional evidence.",
        )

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
    require_intact_audit_chain(db, organization_id=case.organization_id, operation_name="evidence.authorize")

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


@vault_router.get("/status")
def get_vault_status(current_user: User = Depends(get_current_user)):
    """Report current vault encryption mode and active KEK key identifier (never returning key material)."""
    require_roles(
        current_user.role,
        {Role.ORG_ADMIN, Role.LEAD_INVESTIGATOR, Role.CASE_AUDITOR, Role.PLATFORM_ADMIN},
        "inspect vault status",
    )
    settings = get_settings()
    enabled = settings.effective_vault_encryption_enabled()
    key_ids: list[str] = []
    config_error: Optional[str] = None
    try:
        keyring = load_vault_keyring(settings) if enabled else None
        if keyring:
            key_ids = keyring.key_ids
    except VaultConfigurationError as exc:
        config_error = str(exc)

    return {
        "app_env": settings.app_env,
        "encryption_enabled": enabled,
        "active_key_id": settings.vault_active_key_id if enabled else None,
        "loaded_key_ids": key_ids,
        "configuration_valid": config_error is None,
        "configuration_error": config_error,
    }


@vault_router.post("/rotate-key")
def rotate_vault_key(
    payload: VaultKeyRotateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Re-wrap encrypted evidence DEKs under target_key_id (Org Admin or Platform Admin)."""
    require_roles(current_user.role, {Role.ORG_ADMIN, Role.PLATFORM_ADMIN}, "rotate vault KEK")
    require_intact_audit_chain(db, organization_id=current_user.organization_id, operation_name="vault.rotate_key")
    try:
        result = rotate_organization_vault_keys(
            db,
            organization_id=current_user.organization_id,
            actor=current_user,
            target_key_id=payload.target_key_id,
        )
    except VaultConfigurationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    db.commit()
    return result
