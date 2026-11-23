import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    Case,
    CustodyEvent,
    EvidenceItem,
    ExecutionState,
    InvestigationJob,
    NormalizedArtifactRecord,
    User,
)
from app.services.audit_service import record_audit_event, require_intact_audit_chain
from app.services.custody_service import compute_sha256, verify_evidence_integrity
from app.services.event_bus import event_bus
from app.services.time_provenance import assess_timestamp_provenance

# Ensure sibling forensic package is importable when backend starts standalone
_FORENSIC_PKG_ROOT = Path(__file__).resolve().parents[3] / "forensic"
if str(_FORENSIC_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_FORENSIC_PKG_ROOT))

import logging
logging.getLogger("scapy.loading").setLevel(logging.ERROR)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from sherlock_forensic.pipeline import ForensicExtractionPipeline  # noqa: E402
from sherlock_forensic.schemas.artifact import ExtractionReport  # noqa: E402


_STATUS_TO_EXECUTION_STATE = {
    "COMPLETED": ExecutionState.COMPLETED,
    "COMPLETED_WITH_LIMITATIONS": ExecutionState.COMPLETED,
    "INSUFFICIENT_EVIDENCE": ExecutionState.INSUFFICIENT_EVIDENCE,
    "NOT_IN_SCOPE": ExecutionState.NOT_IN_SCOPE,
    "FAILED": ExecutionState.FAILED,
}


def run_case_extraction(
    db: Session,
    *,
    case: Case,
    actor: User,
    evidence_ids: Optional[list[str]] = None,
) -> tuple[InvestigationJob, list[ExtractionReport]]:
    """
    Execute working-copy-only forensic extraction for authorized, integrity-verified
    evidence in a case using the integrated prot1-main pipeline, persisting
    NormalizedArtifactRecord entries with full provenance.
    """
    settings = get_settings()
    next_version = (
        db.execute(
            select(func.coalesce(func.max(InvestigationJob.version), 0)).where(
                InvestigationJob.case_id == case.id,
                InvestigationJob.job_type == "EXTRACTION",
            )
        ).scalar_one()
        + 1
    )

    job = InvestigationJob(
        id=str(uuid.uuid4()),
        organization_id=case.organization_id,
        case_id=case.id,
        job_type="EXTRACTION",
        status=ExecutionState.RUNNING,
        version=next_version,
        summary_message="Running forensic artifact extraction on authorized working copies.",
        created_by_id=actor.id,
        started_at=datetime.now(timezone.utc),
    )
    db.add(job)
    db.flush()

    event_bus.publish(case.id, "job.started", {"job_id": job.id, "job_type": "EXTRACTION", "version": next_version})

    stmt = select(EvidenceItem).where(
        EvidenceItem.case_id == case.id,
        EvidenceItem.organization_id == case.organization_id,
    )
    if evidence_ids:
        stmt = stmt.where(EvidenceItem.id.in_(evidence_ids))
    items = list(db.execute(stmt.order_by(EvidenceItem.registered_at.asc())).scalars().all())

    if not items:
        job.status = ExecutionState.INSUFFICIENT_EVIDENCE
        job.summary_message = "No evidence registered for this case."
        job.completed_at = datetime.now(timezone.utc)
        db.flush()
        return job, []

    pipeline = ForensicExtractionPipeline()
    reports: list[ExtractionReport] = []
    total_artifacts = 0
    blocked_items: list[str] = []
    failed_items: list[str] = []

    for item in items:
        if not item.examination_authorized:
            blocked_items.append(f"{item.evidence_uid}: examination not authorized")
            continue

        orig_path = Path(item.original_storage_path)
        if not orig_path.exists():
            failed_items.append(f"{item.evidence_uid}: preserved original missing")
            continue

        if item.is_encrypted_at_rest:
            integrity = verify_evidence_integrity(db, evidence=item, actor=actor)
            if not integrity.get("original_intact"):
                item.integrity_verified = False
                failed_items.append(
                    f"{item.evidence_uid}: encrypted vault integrity check failed ({integrity.get('failure_reason') or 'hash mismatch'})"
                )
                continue
        else:
            orig_sha = compute_sha256(orig_path)
            if orig_sha != item.sha256:
                item.integrity_verified = False
                failed_items.append(f"{item.evidence_uid}: original SHA-256 mismatch")
                continue

        wc_path = Path(item.working_copy_path)
        if not wc_path.exists():
            failed_items.append(f"{item.evidence_uid}: working copy missing")
            continue

        wc_sha = compute_sha256(wc_path)
        if wc_sha != item.sha256:
            failed_items.append(f"{item.evidence_uid}: working copy SHA-256 mismatch")
            continue

        output_root = Path(settings.evidence_storage_root) / case.id / "extractions" / f"v{next_version}_{item.evidence_uid}"
        report = pipeline.extract(
            evidence_id=item.id,
            working_copy_path=wc_path,
            source_filename=item.filename,
            source_hash=item.sha256,
            output_root=output_root,
            declared_type=item.declared_type or (item.detected_type if item.detected_type != "unknown" else None),
        )
        reports.append(report)

        for art in report.artifacts:
            art_payload = dict(art.payload or {})
            verified_utc, time_prov, time_lims = assess_timestamp_provenance(
                raw_timestamp=art_payload.get("raw_timestamp") or art.event_timestamp,
                existing_event_dt=art.event_timestamp,
                artifact_domain=art.artifact_domain,
                artifact_type=art.artifact_type,
                source_filename=art.source_filename,
                payload=art_payload,
            )
            art_payload["_time_provenance"] = time_prov
            combined_limitations = list(dict.fromkeys([*(art.limitations or []), *time_lims]))
            db.add(
                NormalizedArtifactRecord(
                    id=str(uuid.uuid4()),
                    organization_id=case.organization_id,
                    case_id=case.id,
                    evidence_id=item.id,
                    job_id=job.id,
                    artifact_domain=art.artifact_domain,
                    artifact_type=art.artifact_type,
                    source_filename=art.source_filename,
                    source_hash=art.source_hash,
                    source_locator=art.source_locator,
                    extraction_tool=art.extraction_tool,
                    extractor_version=art.extractor_version,
                    extraction_timestamp=art.extraction_timestamp,
                    extraction_status=art.extraction_status,
                    limitations=combined_limitations,
                    event_timestamp=verified_utc,
                    summary=art.summary,
                    payload=art_payload,
                )
            )
            total_artifacts += 1

        if report.status == "FAILED":
            failed_items.append(f"{item.evidence_uid}: {'; '.join(report.errors)}")

        db.add(
            CustodyEvent(
                organization_id=case.organization_id,
                case_id=case.id,
                evidence_id=item.id,
                action="EXTRACTION_COMPLETED" if report.status != "FAILED" else "EXTRACTION_FAILED",
                actor_id=actor.id,
                sha256_observed=wc_sha,
                details={
                    "job_id": job.id,
                    "status": report.status,
                    "artifact_count": len(report.artifacts),
                    "limitations": report.limitations,
                    "errors": report.errors,
                },
            )
        )

    if blocked_items and not reports and not failed_items:
        job.status = ExecutionState.BLOCKED
        job.summary_message = "; ".join(blocked_items)
    elif failed_items and total_artifacts == 0:
        job.status = ExecutionState.FAILED
        job.error_detail = "; ".join(failed_items)
        job.summary_message = f"Extraction failed for all eligible evidence ({len(failed_items)} failure(s))."
    elif total_artifacts == 0 and reports:
        job.status = _STATUS_TO_EXECUTION_STATE.get(reports[0].status, ExecutionState.INSUFFICIENT_EVIDENCE)
        job.summary_message = "Extraction finished with zero extractable artifacts."
    else:
        job.status = ExecutionState.COMPLETED
        job.summary_message = (
            f"Extracted {total_artifacts} normalized artifact(s) across {len(reports)} evidence item(s)."
        )

    job.result_metadata = {
        "total_artifacts": total_artifacts,
        "processed_evidence_count": len(reports),
        "blocked_items": blocked_items,
        "failed_items": failed_items,
        "reports": [
            {
                "evidence_id": r.evidence_id,
                "evidence_type": r.evidence_type,
                "status": r.status,
                "artifact_count": len(r.artifacts),
                "limitations": r.limitations,
                "errors": r.errors,
                "statistics": r.statistics,
            }
            for r in reports
        ],
    }
    job.completed_at = datetime.now(timezone.utc)

    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="investigation.extraction",
        resource_type="job",
        resource_id=job.id,
        outcome=job.status.value,
        metadata={"total_artifacts": total_artifacts, "processed": len(reports), "blocked": len(blocked_items)},
    )
    db.flush()
    event_bus.publish(
        case.id,
        "job.completed",
        {"job_id": job.id, "job_type": "EXTRACTION", "status": job.status.value, "total_artifacts": total_artifacts},
    )
    return job, reports
