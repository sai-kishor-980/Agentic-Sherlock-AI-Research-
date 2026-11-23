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


def _parse_locator_offset(source_locator: str) -> int:
    m = _LOCATOR_OFFSET_RE.search(source_locator or "")
    if not m:
        return 0
    if m.group(1):
        return int(m.group(1), 16)
    if m.group(2):
        return int(m.group(2))
    return 0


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

