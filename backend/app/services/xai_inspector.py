"""Bounded, working-copy-only byte-level XAI evidence inspector with path containment and audit logging."""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any, Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import EvidenceItem, NormalizedArtifactRecord, User
from app.services.audit_service import record_audit_event
from app.services.custody_service import compute_sha256, ensure_working_copy

MAX_INSPECT_BYTES = 1024
_LOCATOR_OFFSET_RE = re.compile(r"(?:offset|byte)[=: ]+(?:0x([0-9a-fA-F]+)|(\d+))")
_LOCATOR_LEN_RE = re.compile(r"(?:len|length)[=: ]+(?:0x([0-9a-fA-F]+)|(\d+))")


def _parse_locator_offset(source_locator: str) -> int:
    m = _LOCATOR_OFFSET_RE.search(source_locator or "")
    if not m:
        return 0
    if m.group(1):
        return int(m.group(1), 16)
    if m.group(2):
        return int(m.group(2))
    return 0


def _parse_locator_length(source_locator: str) -> Optional[int]:
    m = _LOCATOR_LEN_RE.search(source_locator or "")
    if not m:
        return None
    if m.group(1):
        return int(m.group(1), 16)
    if m.group(2):
        return int(m.group(2))
    return None


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    total = len(data)
    entropy = 0.0
    for c in counts.values():
        p = c / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def inspect_artifact_bytes(
    db: Session,
    *,
    artifact: NormalizedArtifactRecord,
    actor: User,
    offset: Optional[int] = None,
    length: int = 256,
) -> dict[str, Any]:
    """Read bounded (<= 1024B) hex/ASCII slice strictly from verified isolated working copy (never original vault)."""
    if length < 1 or length > MAX_INSPECT_BYTES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Inspect length must be between 1 and {MAX_INSPECT_BYTES} bytes.",
        )

    evidence = db.get(EvidenceItem, artifact.evidence_id)
    if evidence is None or evidence.case_id != artifact.case_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent evidence item missing.")

    settings = get_settings()
    workspace_root = Path(settings.case_workspace_root).resolve()

    target_path = Path(evidence.working_copy_path).resolve() if evidence.working_copy_path else None
    if target_path and not target_path.is_relative_to(workspace_root):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Working copy path containment check failed; byte inspection denied.",
        )

    wc_path = ensure_working_copy(db, evidence=evidence, actor=actor).resolve()
    if not wc_path.is_relative_to(workspace_root):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Working copy path containment check failed; byte inspection denied.",
        )
    if not wc_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Working copy file unavailable.")

    wc_sha = compute_sha256(wc_path)
    if wc_sha != evidence.sha256:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Working copy SHA-256 verification failed; refusing byte inspection.",
        )

    file_size = wc_path.stat().st_size
    resolved_offset = _parse_locator_offset(artifact.source_locator) if offset is None else int(offset)
    if resolved_offset < 0:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Offset must be non-negative.")
    if resolved_offset >= file_size and file_size > 0:
        resolved_offset = max(0, file_size - min(length, file_size))

    with wc_path.open("rb") as fh:
        fh.seek(resolved_offset)
        slice_bytes = fh.read(length)

    printable_cnt = sum(1 for b in slice_bytes if 32 <= b <= 126)
    null_cnt = sum(1 for b in slice_bytes if b == 0)
    rows: list[dict[str, Any]] = []
    for rel in range(0, len(slice_bytes), 16):
        chunk = slice_bytes[rel : rel + 16]
        hex_str = " ".join(f"{b:02x}" for b in chunk)
        ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        rows.append(
            {
                "offset_hex": f"0x{resolved_offset + rel:08x}",
                "offset_dec": resolved_offset + rel,
                "hex": hex_str,
                "ascii": ascii_str,
            }
        )

    record_audit_event(
        db,
        organization_id=artifact.organization_id,
        case_id=artifact.case_id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="artifact.byte_inspect",
        resource_type="artifact",
        resource_id=artifact.id,
        metadata={
            "evidence_id": evidence.id,
            "offset": resolved_offset,
            "bytes_read": len(slice_bytes),
            "working_copy_verified": True,
        },
    )

    return {
        "artifact_id": artifact.id,
        "evidence_id": evidence.id,
        "evidence_uid": evidence.evidence_uid,
        "source_filename": artifact.source_filename,
        "source_locator": artifact.source_locator,
        "working_copy_sha256_verified": True,
        "source": "ISOLATED_VERIFIED_WORKING_COPY",
        "total_file_size_bytes": file_size,
        "offset": resolved_offset,
        "length_requested": length,
        "inspected_length": len(slice_bytes),
        "bytes_returned": len(slice_bytes),
        "bytes_inspected": len(slice_bytes),
        "shannon_entropy": _shannon_entropy(slice_bytes),
        "printable_ratio": round(printable_cnt / max(len(slice_bytes), 1), 4),
        "null_byte_ratio": round(null_cnt / max(len(slice_bytes), 1), 4),
        "hex_dump": "\n".join(f"{r['offset_hex']}  {r['hex']}  |{r['ascii']}|" for r in rows),
        "hex_rows": rows,
        "raw_hex": slice_bytes.hex(),
    }


def verify_physical_source_locator(
    db: Session,
    *,
    artifact: NormalizedArtifactRecord,
    actor: Optional[User] = None,
    working_copy_override: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Re-verify physical source locator tuple (parent_hash, offset, length, record_id, byte_sha256)
    against the preserved working copy.

    Validates:
    - Parent evidence file exists and matches source_hash
    - Physical byte offset bounds and length bounds against working copy file size
    - Re-reads byte slice and compares SHA-256 against source_byte_sha256
    - For noncontiguous / parsed artifacts, explicitly reports physical verification as unavailable
      while preserving logical provenance.
    """
    import hashlib

    evidence = db.get(EvidenceItem, artifact.evidence_id)
    if evidence is None:
        return {
            "artifact_id": artifact.id,
            "evidence_id": artifact.evidence_id,
            "verification_status": "PARENT_EVIDENCE_NOT_FOUND",
            "physical_verified": False,
            "error": f"Parent evidence item {artifact.evidence_id} missing from database.",
        }

    # Resolve working copy path
    if working_copy_override and working_copy_override.exists():
        wc_path = working_copy_override.resolve()
    else:
        if evidence.working_copy_path and Path(evidence.working_copy_path).exists():
            wc_path = Path(evidence.working_copy_path).resolve()
        else:
            if actor:
                wc_path = ensure_working_copy(db, evidence=evidence, actor=actor).resolve()
            else:
                return {
                    "artifact_id": artifact.id,
                    "evidence_id": artifact.evidence_id,
                    "verification_status": "WORKING_COPY_UNAVAILABLE",
                    "physical_verified": False,
                    "error": "Working copy path does not exist and no actor provided to reconstruct.",
                }

    # 1. Parent evidence integrity check
    wc_sha = compute_sha256(wc_path)
    if wc_sha != artifact.source_hash:
        return {
            "artifact_id": artifact.id,
            "evidence_id": artifact.evidence_id,
            "source_filename": artifact.source_filename,
            "source_locator": artifact.source_locator,
            "verification_status": "PARENT_INTEGRITY_TAMPERED",
            "parent_integrity_verified": False,
            "physical_verified": False,
            "expected_parent_sha256": artifact.source_hash,
            "actual_parent_sha256": wc_sha,
            "error": "Parent evidence working copy SHA-256 does not match artifact source_hash.",
        }

    # 2. Extract physical locator parameters
    ploc = (artifact.payload or {}).get("_physical_locator")
    offset = None
    length = None
    record_id = None
    expected_byte_sha = None
    grounding_tier = "LOGICAL_PROVENANCE_ONLY"

    if isinstance(ploc, dict):
        grounding_tier = ploc.get("grounding_tier", "LOGICAL_PROVENANCE_ONLY")
        offset = ploc.get("byte_offset")
        length = ploc.get("byte_length")
        record_id = ploc.get("record_id")
        expected_byte_sha = ploc.get("source_byte_sha256")
    else:
        # Check if source_locator string carries structured physical offset/len
        parsed_off = _parse_locator_offset(artifact.source_locator)
        parsed_len = _parse_locator_length(artifact.source_locator)
        if parsed_off > 0 or "offset=" in (artifact.source_locator or "").lower():
            offset = parsed_off
            length = parsed_len or 256
            grounding_tier = "PHYSICALLY_GROUNDED"

    # 3. Handle non-contiguous / derived artifacts
    if grounding_tier != "PHYSICALLY_GROUNDED" or offset is None or length is None:
        return {
            "artifact_id": artifact.id,
            "evidence_id": artifact.evidence_id,
            "source_filename": artifact.source_filename,
            "source_locator": artifact.source_locator,
            "grounding_tier": "LOGICAL_PROVENANCE_ONLY",
            "verification_status": "VERIFICATION_UNAVAILABLE",
            "parent_integrity_verified": True,
            "physical_verified": False,
            "reason": (
                (ploc.get("reason") if isinstance(ploc, dict) else None)
                or "Artifact utilizes logical provenance; physical byte-level verification unavailable for non-contiguous or derived records."
            ),
        }

    # 4. Validate offset & length bounds
    file_size = wc_path.stat().st_size
    if offset < 0 or length <= 0 or (offset + length) > file_size:
        return {
            "artifact_id": artifact.id,
            "evidence_id": artifact.evidence_id,
            "source_filename": artifact.source_filename,
            "source_locator": artifact.source_locator,
            "grounding_tier": "PHYSICALLY_GROUNDED",
            "verification_status": "INVALID_OFFSET_BOUNDS",
            "parent_integrity_verified": True,
            "physical_verified": False,
            "byte_offset": offset,
            "byte_length": length,
            "file_size_bytes": file_size,
            "error": f"Offset range [{offset}:{offset + length}] exceeds working copy size ({file_size} bytes).",
        }

    # 5. Read byte slice and verify SHA-256
    with wc_path.open("rb") as fh:
        fh.seek(offset)
        slice_bytes = fh.read(length)

    computed_byte_sha = hashlib.sha256(slice_bytes).hexdigest()
    if expected_byte_sha and computed_byte_sha != expected_byte_sha:
        return {
            "artifact_id": artifact.id,
            "evidence_id": artifact.evidence_id,
            "source_filename": artifact.source_filename,
            "source_locator": artifact.source_locator,
            "grounding_tier": "PHYSICALLY_GROUNDED",
            "verification_status": "BITSTREAM_TAMPER_DETECTED",
            "parent_integrity_verified": True,
            "physical_verified": False,
            "byte_offset": offset,
            "byte_length": length,
            "expected_byte_sha256": expected_byte_sha,
            "actual_byte_sha256": computed_byte_sha,
            "error": "Bitstream slice verification failed; slice bytes have been tampered or altered.",
        }

    return {
        "artifact_id": artifact.id,
        "evidence_id": artifact.evidence_id,
        "source_filename": artifact.source_filename,
        "source_locator": artifact.source_locator,
        "grounding_tier": "PHYSICALLY_GROUNDED",
        "verification_status": "VERIFIED_BITSTREAM_MATCH",
        "parent_integrity_verified": True,
        "physical_verified": True,
        "byte_offset": offset,
        "byte_length": length,
        "record_id": record_id,
        "source_byte_sha256": computed_byte_sha,
        "shannon_entropy": _shannon_entropy(slice_bytes),
    }


def audit_case_grounding_coverage(
    db: Session,
    *,
    case: Case,
    working_copy_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Audit logical provenance coverage vs physical bitstream verification coverage
    separately across all artifacts in a case.
    """
    from sqlalchemy import select

    artifacts = list(
        db.execute(
            select(NormalizedArtifactRecord).where(
                NormalizedArtifactRecord.case_id == case.id,
                NormalizedArtifactRecord.organization_id == case.organization_id,
            )
        )
        .scalars()
        .all()
    )

    total = len(artifacts)
    if total == 0:
        return {
            "total_artifacts": 0,
            "logical_provenance_count": 0,
            "logical_provenance_rate": 0.0,
            "physical_verified_count": 0,
            "physical_verification_rate": 0.0,
            "unavailable_physical_count": 0,
            "tampered_count": 0,
            "status": "NO_ARTIFACTS",
        }

    logical_cnt = 0
    physical_verified_cnt = 0
    unavailable_cnt = 0
    tampered_cnt = 0

    for a in artifacts:
        if a.source_filename and len(a.source_hash or "") == 64 and a.source_locator:
            logical_cnt += 1

        res = verify_physical_source_locator(db, artifact=a)
        if res.get("physical_verified"):
            physical_verified_cnt += 1
        elif res.get("verification_status") in ("BITSTREAM_TAMPER_DETECTED", "PARENT_INTEGRITY_TAMPERED"):
            tampered_cnt += 1
        else:
            unavailable_cnt += 1

    return {
        "total_artifacts": total,
        "logical_provenance_count": logical_cnt,
        "logical_provenance_rate": round(logical_cnt / total, 4),
        "physical_verified_count": physical_verified_cnt,
        "physical_verification_rate": round(physical_verified_cnt / total, 4),
        "unavailable_physical_count": unavailable_cnt,
        "tampered_count": tampered_cnt,
        "status": "AUDITED",
    }

