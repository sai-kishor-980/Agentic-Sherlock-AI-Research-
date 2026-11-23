from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.entities import ReportSnapshot, SISVersion, User
from app.schemas.report import ReportGenerateRequest, ReportSnapshotRead
from app.services.audit_service import require_intact_audit_chain
from app.services.case_access import get_authorized_case
from app.services.report_service import generate_immutable_report, verify_report_integrity

router = APIRouter(tags=["reports"])


@router.get("/cases/{case_id}/reports", response_model=list[ReportSnapshotRead])
def list_reports(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    return db.execute(
        select(ReportSnapshot)
        .where(ReportSnapshot.case_id == case.id, ReportSnapshot.organization_id == case.organization_id)
        .order_by(ReportSnapshot.created_at.desc())
    ).scalars().all()


@router.post("/cases/{case_id}/reports/generate", response_model=ReportSnapshotRead, status_code=status.HTTP_201_CREATED)
def generate_report(
    case_id: str,
    req: ReportGenerateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_export=True)
    require_intact_audit_chain(db, organization_id=case.organization_id, operation_name="report.generate")

    if req.sis_version_id:
        sis = db.get(SISVersion, req.sis_version_id)
    else:
        sis = db.execute(
            select(SISVersion).where(SISVersion.case_id == case.id).order_by(SISVersion.version_number.desc())
        ).scalars().first()
    if sis is None or sis.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No SIS snapshot available for reporting.")
    snap = generate_immutable_report(db, case=case, sis=sis, actor=current_user)
    db.commit()
    db.refresh(snap)
    return snap


@router.get("/cases/{case_id}/reports/{report_id}/verify")
def verify_report(
    case_id: str,
    report_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Verify persisted JSON + post-render PDF hashes and external report_manifest.json."""
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    snap = db.get(ReportSnapshot, report_id)
    if snap is None or snap.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report snapshot not found.")
    return verify_report_integrity(snap)


@router.get("/cases/{case_id}/reports/{report_id}/download")
def download_report(
    case_id: str,
    report_id: str,
    fmt: str = Query(default="pdf", pattern="^(json|pdf)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_export=True)
    snap = db.get(ReportSnapshot, report_id)
    if snap is None or snap.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report snapshot not found.")
    target = Path(snap.pdf_path if fmt == "pdf" else snap.json_path)
    if not target.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report file missing from immutable storage.")
    media = "application/pdf" if fmt == "pdf" else "application/json"
    return FileResponse(path=str(target), media_type=media, filename=target.name)
