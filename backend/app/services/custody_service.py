import hashlib
import os
import shutil
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import Case, CustodyEvent, EvidenceItem, User
from app.services.audit_service import record_audit_event


EXTENSION_MAP = {
    ".e01": "disk",
    ".ex01": "disk",
    ".raw": "disk",
    ".img": "disk",
    ".dd": "disk",
    ".001": "disk",
    ".bin": "disk",
    ".mem": "memory",
    ".dmp": "memory",
    ".vmem": "memory",
    ".pcap": "pcap",
    ".pcapng": "pcap",
    ".evtx": "eventlog",
    ".lnk": "lnk",
    ".pf": "prefetch",
    ".eml": "email",
    ".msg": "email",
    ".mbox": "email",
    ".automaticdestinations-ms": "jumplist",
    ".customdestinations-ms": "jumplist",
    ".mft": "mft",
}


def detect_evidence_type(filename: str, declared_type: Optional[str] = None) -> str:
    """Detect evidence category mirroring prot1-main EvidenceDetector rules."""
    p = Path(filename)
    name_lower = p.name.lower()
    if name_lower == "$mft":
        return "mft"
    if name_lower.startswith("$i") or name_lower.startswith("$r") or name_lower == "$recycle.bin":
        return "recyclebin"
    if name_lower in {"sam", "system", "software", "security", "default", "ntuser.dat", "usrclass.dat", "amcache.hve"} or name_lower.endswith("_ntuser.dat"):
        return "registry"
    suffix = p.suffix.lower()
    if suffix == ".reg":
        return "registry"
    if suffix == ".raw" and any(k in name_lower for k in ("mem", "ram", "dmp", "vol", "vmem")):
        return "memory"
    if suffix in EXTENSION_MAP:
        return EXTENSION_MAP[suffix]
    if declared_type:
        return declared_type.lower()
    return "unknown"


def compute_sha256(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute SHA-256 digest of a file without modifying it."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_filename(filename: str) -> str:
    return Path(filename).name.replace("..", "_")


def register_evidence_stream(
    db: Session,
    *,
    case: Case,
    actor: User,
    filename: str,
    stream: BinaryIO,
    source_kind: str = "web_upload",
    declared_type: Optional[str] = None,
    original_source_path: Optional[str] = None,
) -> EvidenceItem:
    """
    Register evidence into immutable original vault, compute SHA-256,
    mark original read-only, create isolated working copy, and log custody events.
    """
    settings = get_settings()
    safe_name = _safe_filename(filename)
    existing_count = db.execute(
        select(func.count(EvidenceItem.id)).where(EvidenceItem.case_id == case.id)
    ).scalar_one()
    evidence_uid = f"EVD-{existing_count + 1:03d}"
    item_uuid = str(uuid.uuid4())

    vault_dir = settings.evidence_storage_root / case.organization_id / case.id / item_uuid / "original"
    vault_dir.mkdir(parents=True, exist_ok=True)
    vault_file = vault_dir / safe_name

    hasher = hashlib.sha256()
    total_bytes = 0
    with open(vault_file, "wb") as out:
        while chunk := stream.read(1024 * 1024):
            out.write(chunk)
            hasher.update(chunk)
            total_bytes += len(chunk)

    sha256_hex = hasher.hexdigest()
    # Mark original evidence file read-only to prevent accidental mutation
    try:
        os.chmod(vault_file, stat.S_IREAD)
    except OSError:
        pass

    detected = detect_evidence_type(safe_name, declared_type=declared_type)
    evidence = EvidenceItem(
        id=item_uuid,
        organization_id=case.organization_id,
        case_id=case.id,
        evidence_uid=evidence_uid,
        filename=safe_name,
        source_kind=source_kind,
        declared_type=declared_type,
        detected_type=detected,
        format_validated=detected != "unknown",
        file_size_bytes=total_bytes,
        sha256=sha256_hex,
        original_storage_path=str(vault_file),
        original_source_path=original_source_path,
        custody_status="PRESERVED",
        integrity_verified=True,
        registered_by_id=actor.id,
    )
    db.add(evidence)
    db.flush()

    db.add(
        CustodyEvent(
            organization_id=case.organization_id,
            case_id=case.id,
            evidence_id=evidence.id,
            action="REGISTERED",
            actor_id=actor.id,
            sha256_observed=sha256_hex,
            details={"filename": safe_name, "size_bytes": total_bytes, "source_kind": source_kind},
        )
    )
    db.add(
        CustodyEvent(
            organization_id=case.organization_id,
            case_id=case.id,
            evidence_id=evidence.id,
            action="INTEGRITY_VERIFIED",
            actor_id=actor.id,
            sha256_observed=sha256_hex,
            details={"method": "sha256_ingest", "verified": True},
        )
    )

    ensure_working_copy(db, evidence=evidence, actor=actor)
    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="evidence.register",
        resource_type="evidence",
        resource_id=evidence.id,
        metadata={"evidence_uid": evidence_uid, "sha256": sha256_hex, "detected_type": detected},
    )
    return evidence


def ensure_working_copy(db: Session, *, evidence: EvidenceItem, actor: User) -> Path:
    """Create or verify a dedicated writable working copy separate from the immutable original."""
    settings = get_settings()
    original_path = Path(evidence.original_storage_path)
    if not original_path.exists():
        raise FileNotFoundError(f"Original preserved evidence missing: {original_path}")

    working_dir = settings.case_workspace_root / evidence.organization_id / evidence.case_id / evidence.id / "working"
    working_dir.mkdir(parents=True, exist_ok=True)
    working_file = working_dir / evidence.filename

    if not working_file.exists():
        shutil.copy2(original_path, working_file)
        try:
            os.chmod(working_file, stat.S_IREAD | stat.S_IWRITE)
        except OSError:
            pass
        observed = compute_sha256(working_file)
        if observed != evidence.sha256:
            raise ValueError(f"Working copy SHA-256 mismatch for {evidence.evidence_uid}")
        evidence.working_copy_path = str(working_file)
        evidence.custody_status = "WORKING_COPY_READY"
        db.add(
            CustodyEvent(
                organization_id=evidence.organization_id,
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                action="WORKING_COPY_CREATED",
                actor_id=actor.id,
                sha256_observed=observed,
                details={"working_copy_path": str(working_file)},
            )
        )
    return working_file


def verify_evidence_integrity(db: Session, *, evidence: EvidenceItem, actor: User) -> dict:
    """Recompute SHA-256 on original preserved evidence and working copy."""
    orig_path = Path(evidence.original_storage_path)
    orig_hash = compute_sha256(orig_path)
    orig_ok = orig_hash == evidence.sha256

    work_hash: Optional[str] = None
    work_ok: Optional[bool] = None
    if evidence.working_copy_path and Path(evidence.working_copy_path).exists():
        work_hash = compute_sha256(Path(evidence.working_copy_path))
        work_ok = work_hash == evidence.sha256

    evidence.integrity_verified = bool(orig_ok)
    action = "INTEGRITY_VERIFIED" if orig_ok else "HASH_MISMATCH"
    db.add(
        CustodyEvent(
            organization_id=evidence.organization_id,
            case_id=evidence.case_id,
            evidence_id=evidence.id,
            action=action,
            actor_id=actor.id,
            sha256_observed=orig_hash,
            details={"original_intact": orig_ok, "working_copy_intact": work_ok},
        )
    )
    record_audit_event(
        db,
        organization_id=evidence.organization_id,
        case_id=evidence.case_id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="evidence.verify_integrity",
        resource_type="evidence",
        resource_id=evidence.id,
        outcome="SUCCESS" if orig_ok else "INTEGRITY_FAILURE",
        metadata={"original_intact": orig_ok, "working_copy_intact": work_ok},
    )
    return {
        "evidence_id": evidence.id,
        "expected_sha256": evidence.sha256,
        "observed_original_sha256": orig_hash,
        "observed_working_sha256": work_hash,
        "original_intact": orig_ok,
        "working_copy_intact": work_ok,
        "checked_at": datetime.now(timezone.utc),
    }


def authorize_evidence(
    db: Session,
    *,
    evidence: EvidenceItem,
    actor: User,
    examination_authorized: bool,
    remote_transfer_authorized: bool,
    notes: str = "",
) -> EvidenceItem:
    """Record explicit examination and remote transfer authorization flags."""
    if examination_authorized:
        evidence.examination_authorized = True
        evidence.examination_authorized_by_id = actor.id
        db.add(
            CustodyEvent(
                organization_id=evidence.organization_id,
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                action="EXAMINATION_AUTHORIZED",
                actor_id=actor.id,
                sha256_observed=evidence.sha256,
                details={"notes": notes},
            )
        )
    if remote_transfer_authorized:
        evidence.remote_transfer_authorized = True
        evidence.remote_transfer_authorized_by_id = actor.id
        db.add(
            CustodyEvent(
                organization_id=evidence.organization_id,
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                action="REMOTE_TRANSFER_AUTHORIZED",
                actor_id=actor.id,
                sha256_observed=evidence.sha256,
                details={"scope": "extracted_observations_only", "notes": notes},
            )
        )
    record_audit_event(
        db,
        organization_id=evidence.organization_id,
        case_id=evidence.case_id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="evidence.authorize",
        resource_type="evidence",
        resource_id=evidence.id,
        metadata={
            "examination_authorized": evidence.examination_authorized,
            "remote_transfer_authorized": evidence.remote_transfer_authorized,
        },
    )
    return evidence

