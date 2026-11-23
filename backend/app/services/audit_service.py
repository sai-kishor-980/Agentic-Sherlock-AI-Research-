"""Tamper-evident per-organization audit ledger with hash chaining, HMAC-SHA256, and secondary JSONL mirror.

Design notes (Technical Correction #2):
- Primary authoritative record lives in the ACID DB transaction (`audit_logs` table) with outbox sync state
  `ledger_sync_state` (`PENDING_MIRROR` -> `SYNCED`).
- External `audit_ledger.jsonl` is explicitly a secondary integrity mirror protected by HMAC signatures, NOT
  claiming that a local filesystem file is inherently tamper-proof against host root compromise.
- Concurrency safety: serializes sequence allocation per organization (`FOR UPDATE` on PostgreSQL; per-org
  threading lock + savepoint retry on IntegrityError/SQLITE_BUSY on SQLite).
- Crash vs Tamper distinction: trailing `PENDING_MIRROR` rows or a single truncated trailing JSONL line are
  classified as recoverable crash artifacts (`MIRROR_LAGGING_RECOVERABLE` / `RECOVERABLE_TRAILING_CRASH_TAIL`);
  mid-chain hash breaks, HMAC mismatches, or sequence gaps trigger `TAMPER_DETECTED`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import HTTPException, status
from sqlalchemy import event, select, text, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.vault_crypto import VaultConfigurationError, decode_256bit_key_material
from app.models.entities import AuditLog, Organization

GENESIS_HASH = "0" * 64

_LOCK_GUARD = threading.Lock()
_ORG_ALLOC_LOCKS: dict[str, threading.Lock] = {}
_LEDGER_FILE_LOCK = threading.Lock()


def _org_lock(org_id: str) -> threading.Lock:
    with _LOCK_GUARD:
        lock = _ORG_ALLOC_LOCKS.get(org_id)
        if lock is None:
            lock = threading.Lock()
            _ORG_ALLOC_LOCKS[org_id] = lock
        return lock


def _iso_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def get_audit_hmac_key() -> bytes:
    """Resolve HMAC-SHA256 key for audit rows. Fails closed in production if missing or invalid."""
    settings = get_settings()
    if settings.audit_hmac_key:
        return decode_256bit_key_material(settings.audit_hmac_key, label="AUDIT_HMAC_KEY")

    if settings.app_env.lower() == "production":
        raise VaultConfigurationError(
            "AUDIT_HMAC_KEY must be configured with a 256-bit key in production."
        )

    # Non-production deterministic derivation scoped to non-prod secret key
    return hashlib.sha256(f"dev-audit-hmac:{settings.secret_key}".encode("utf-8")).digest()


def _canonical_row_payload(
    *,
    entry_id: str,
    organization_id: str,
    sequence_number: int,
    previous_hash: str,
    case_id: Optional[str],
    actor_id: Optional[str],
    actor_role: Optional[str],
    action: str,
    resource_type: str,
    resource_id: Optional[str],
    outcome: str,
    metadata_json: dict[str, Any],
    created_at_iso: str,
) -> str:
    payload = {
        "id": entry_id,
        "organization_id": organization_id,
        "sequence_number": sequence_number,
        "previous_hash": previous_hash,
        "case_id": case_id,
        "actor_id": actor_id,
        "actor_role": actor_role,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "outcome": outcome,
        "metadata_json": metadata_json or {},
        "created_at": created_at_iso,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_row_hash_and_hmac(
    *,
    entry_id: str,
    organization_id: str,
    sequence_number: int,
    previous_hash: str,
    case_id: Optional[str],
    actor_id: Optional[str],
    actor_role: Optional[str],
    action: str,
    resource_type: str,
    resource_id: Optional[str],
    outcome: str,
    metadata_json: dict[str, Any],
    created_at: datetime,
    hmac_key: Optional[bytes] = None,
) -> tuple[str, str, str]:
    created_iso = _iso_utc(created_at)
    canonical = _canonical_row_payload(
        entry_id=entry_id,
        organization_id=organization_id,
        sequence_number=sequence_number,
        previous_hash=previous_hash,
        case_id=case_id,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        metadata_json=metadata_json,
        created_at_iso=created_iso,
    )
    row_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    key = hmac_key or get_audit_hmac_key()
    sig = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return row_hash, sig, created_iso


def _mirror_record_from_entry(entry: AuditLog, created_iso: str) -> dict[str, Any]:
    return {
        "id": entry.id,
        "organization_id": entry.organization_id,
        "sequence_number": entry.sequence_number,
        "previous_hash": entry.previous_hash,
        "row_hash": entry.row_hash,
        "hmac_signature": entry.hmac_signature,
        "case_id": entry.case_id,
        "actor_id": entry.actor_id,
        "actor_role": entry.actor_role,
        "action": entry.action,
        "resource_type": entry.resource_type,
        "resource_id": entry.resource_id,
        "outcome": entry.outcome,
        "metadata_json": entry.metadata_json,
        "created_at": created_iso,
    }


def _append_mirror_lines(ledger_path: Path, records: list[dict[str, Any]]) -> None:
    if not records:
        return
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with _LEDGER_FILE_LOCK:
        needs_nl = False
        if ledger_path.exists() and ledger_path.stat().st_size > 0:
            try:
                with ledger_path.open("rb") as rfh:
                    rfh.seek(-1, os.SEEK_END)
                    if rfh.read(1) != b"\n":
                        needs_nl = True
            except OSError:
                pass
        with ledger_path.open("a", encoding="utf-8") as fh:
            if needs_nl:
                fh.write("\n")
            for rec in records:
                fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":"), default=str) + "\n")
            fh.flush()
            os.fsync(fh.fileno())


def _mark_rows_synced(bind: Any, entry_ids: list[str]) -> None:
    if not entry_ids:
        return
    try:
        with Session(bind=bind) as sync_db:
            sync_db.execute(
                update(AuditLog)
                .where(AuditLog.id.in_(entry_ids))
                .values(ledger_sync_state="SYNCED")
            )
            sync_db.commit()
    except Exception:
        # Leave rows as PENDING_MIRROR if auxiliary status update fails; reconciler handles it cleanly.
        pass


@event.listens_for(Session, "after_commit")
def _audit_after_commit(session: Session) -> None:
    if session.in_nested_transaction():
        return
    pending = session.info.pop("_pending_audit_mirror_records", [])
    if not pending:
        return
    ledger_path = Path(get_settings().audit_ledger_path)
    records = [item["record"] for item in pending]
    entry_ids = [item["id"] for item in pending]
    try:
        _append_mirror_lines(ledger_path, records)
    except Exception:
        # Dual-write failure preserves authoritative DB row in PENDING_MIRROR state for later reconciliation
        return
    _mark_rows_synced(session.get_bind(), entry_ids)


@event.listens_for(Session, "after_rollback")
def _audit_after_rollback(session: Session) -> None:
    if session.in_nested_transaction():
        return
    session.info.pop("_pending_audit_mirror_records", None)


def _ensure_session_hooks(_db: Session) -> None:
    # Hooks are registered globally on SQLAlchemy Session class to avoid id() reuse hazards.
    return None


def record_audit_event(
    db: Session,
    *,
    organization_id: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    case_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
    outcome: str = "SUCCESS",
    metadata: Optional[dict[str, Any]] = None,
) -> AuditLog:
    """Append a tamper-evident hash-chained and HMAC-signed event to the per-org audit ledger."""
    _ensure_session_hooks(db)
    bind = db.get_bind()
    dialect = bind.dialect.name if bind is not None else "sqlite"
    hmac_key = get_audit_hmac_key()
    clean_meta = metadata or {}

    lock = _org_lock(organization_id)
    with lock:
        last_exc: Optional[Exception] = None
        for attempt in range(8):
            try:
                if dialect == "postgresql":
                    # Serialize per-organization chain sequence across processes
                    db.execute(
                        select(Organization.id)
                        .where(Organization.id == organization_id)
                        .with_for_update()
                    ).first()

                # Consider uncommitted AuditLog objects already staged in this session
                staged = [
                    obj
                    for obj in db.new
                    if isinstance(obj, AuditLog) and obj.organization_id == organization_id
                ]
                if staged:
                    latest_staged = max(staged, key=lambda o: o.sequence_number)
                    prev_seq = latest_staged.sequence_number
                    prev_hash = latest_staged.row_hash
                else:
                    latest_row = db.execute(
                        select(AuditLog.sequence_number, AuditLog.row_hash)
                        .where(AuditLog.organization_id == organization_id)
                        .order_by(AuditLog.sequence_number.desc())
                        .limit(1)
                    ).first()
                    if latest_row is None:
                        prev_seq = 0
                        prev_hash = GENESIS_HASH
                    else:
                        prev_seq = int(latest_row[0])
                        prev_hash = str(latest_row[1] or GENESIS_HASH)

                seq = prev_seq + 1
                entry_id = str(uuid.uuid4())
                now = datetime.now(timezone.utc)
                row_hash, hmac_sig, created_iso = compute_row_hash_and_hmac(
                    entry_id=entry_id,
                    organization_id=organization_id,
                    sequence_number=seq,
                    previous_hash=prev_hash,
                    case_id=case_id,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    outcome=outcome,
                    metadata_json=clean_meta,
                    created_at=now,
                    hmac_key=hmac_key,
                )

                entry = AuditLog(
                    id=entry_id,
                    organization_id=organization_id,
                    sequence_number=seq,
                    case_id=case_id,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    outcome=outcome,
                    metadata_json=clean_meta,
                    previous_hash=prev_hash,
                    row_hash=row_hash,
                    hmac_signature=hmac_sig,
                    ledger_sync_state="PENDING_MIRROR",
                    created_at=now,
                )

                with db.begin_nested():
                    db.add(entry)
                    db.flush()

                mirror_rec = _mirror_record_from_entry(entry, created_iso)
                db.info.setdefault("_pending_audit_mirror_records", []).append(
                    {"id": entry_id, "record": mirror_rec}
                )
                return entry
            except (IntegrityError, OperationalError) as exc:
                last_exc = exc
                time.sleep(0.02 * (attempt + 1))

        raise RuntimeError(
            f"Failed to append audit event cleanly for org '{organization_id}' after retries: {last_exc}"
        )


def verify_audit_chain(
    db: Session,
    *,
    organization_id: Optional[str] = None,
    check_ledger_file: bool = True,
    ledger_path_override: Optional[Path] = None,
) -> dict[str, Any]:
    """Verify per-organization audit hash chains, HMAC signatures, and secondary JSONL mirror."""
    settings = get_settings()
    hmac_key = get_audit_hmac_key()
    ledger_path = ledger_path_override or Path(settings.audit_ledger_path)

    stmt = select(AuditLog)
    if organization_id:
        stmt = stmt.where(AuditLog.organization_id == organization_id)
    stmt = stmt.order_by(AuditLog.organization_id.asc(), AuditLog.sequence_number.asc())
    rows = db.execute(stmt).scalars().all()

    by_org: dict[str, list[AuditLog]] = {}
    for row in rows:
        by_org.setdefault(row.organization_id, []).append(row)

    tamper_findings: list[dict[str, Any]] = []
    pending_mirror_rows: list[str] = []
    db_index: dict[str, AuditLog] = {}

    for org_id, org_rows in by_org.items():
        expected_seq = 1
        expected_prev = GENESIS_HASH
        for row in org_rows:
            db_index[row.id] = row
            if row.ledger_sync_state == "PENDING_MIRROR":
                pending_mirror_rows.append(row.id)

            if row.sequence_number != expected_seq:
                tamper_findings.append(
                    {
                        "source": "db",
                        "organization_id": org_id,
                        "audit_id": row.id,
                        "sequence_number": row.sequence_number,
                        "issue": f"Sequence gap/mismatch: expected {expected_seq}, observed {row.sequence_number}.",
                    }
                )
            if row.previous_hash != expected_prev:
                tamper_findings.append(
                    {
                        "source": "db",
                        "organization_id": org_id,
                        "audit_id": row.id,
                        "sequence_number": row.sequence_number,
                        "issue": f"Previous hash link broken: expected {expected_prev[:12]}..., observed {row.previous_hash[:12]}...",
                    }
                )

            recomputed_hash, recomputed_hmac, _ = compute_row_hash_and_hmac(
                entry_id=row.id,
                organization_id=row.organization_id,
                sequence_number=row.sequence_number,
                previous_hash=row.previous_hash,
                case_id=row.case_id,
                actor_id=row.actor_id,
                actor_role=row.actor_role,
                action=row.action,
                resource_type=row.resource_type,
                resource_id=row.resource_id,
                outcome=row.outcome,
                metadata_json=row.metadata_json,
                created_at=row.created_at,
                hmac_key=hmac_key,
            )
            if not hmac.compare_digest(recomputed_hash, row.row_hash or ""):
                tamper_findings.append(
                    {
                        "source": "db",
                        "organization_id": org_id,
                        "audit_id": row.id,
                        "sequence_number": row.sequence_number,
                        "issue": "Row SHA-256 hash mismatch (column modification or deletion detected).",
                    }
                )
            if not hmac.compare_digest(recomputed_hmac, row.hmac_signature or ""):
                tamper_findings.append(
                    {
                        "source": "db",
                        "organization_id": org_id,
                        "audit_id": row.id,
                        "sequence_number": row.sequence_number,
                        "issue": "Row HMAC-SHA256 signature invalid.",
                    }
                )

            expected_seq = row.sequence_number + 1
            expected_prev = row.row_hash or recomputed_hash

    jsonl_row_count = 0
    trailing_crash_line: Optional[int] = None
    mirror_missing_synced: list[str] = []

    if check_ledger_file and ledger_path.exists():
        raw_lines = ledger_path.read_text(encoding="utf-8", errors="replace").splitlines()
        seen_jsonl_ids: set[str] = set()
        for idx, line in enumerate(raw_lines):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped)
            except json.JSONDecodeError:
                if idx == len(raw_lines) - 1:
                    trailing_crash_line = idx + 1
                    continue
                tamper_findings.append(
                    {
                        "source": "jsonl_mirror",
                        "line": idx + 1,
                        "issue": "Corrupt JSON mid-file in secondary audit_ledger.jsonl.",
                    }
                )
                continue

            rec_org = str(rec.get("organization_id", ""))
            if organization_id and rec_org != organization_id:
                continue

            jsonl_row_count += 1
            rec_id = str(rec.get("id", ""))
            if rec_id in seen_jsonl_ids:
                # Duplicate line from partial retry is warned but still verified against signature
                pass
            seen_jsonl_ids.add(rec_id)

            try:
                rec_dt = datetime.fromisoformat(str(rec.get("created_at", "")).replace("Z", "+00:00"))
                r_hash, r_hmac, _ = compute_row_hash_and_hmac(
                    entry_id=rec_id,
                    organization_id=rec_org,
                    sequence_number=int(rec["sequence_number"]),
                    previous_hash=str(rec["previous_hash"]),
                    case_id=rec.get("case_id"),
                    actor_id=rec.get("actor_id"),
                    actor_role=rec.get("actor_role"),
                    action=str(rec["action"]),
                    resource_type=str(rec["resource_type"]),
                    resource_id=rec.get("resource_id"),
                    outcome=str(rec["outcome"]),
                    metadata_json=rec.get("metadata_json") or {},
                    created_at=rec_dt,
                    hmac_key=hmac_key,
                )
                if not hmac.compare_digest(r_hash, str(rec.get("row_hash", ""))) or not hmac.compare_digest(
                    r_hmac, str(rec.get("hmac_signature", ""))
                ):
                    tamper_findings.append(
                        {
                            "source": "jsonl_mirror",
                            "line": idx + 1,
                            "audit_id": rec_id,
                            "issue": "Secondary JSONL mirror record failed hash/HMAC verification.",
                        }
                    )
            except Exception as exc:
                tamper_findings.append(
                    {
                        "source": "jsonl_mirror",
                        "line": idx + 1,
                        "issue": f"Malformed mirror schema at line {idx + 1}: {exc}",
                    }
                )

            db_match = db_index.get(rec_id)
            if db_match is not None and db_match.row_hash != rec.get("row_hash"):
                tamper_findings.append(
                    {
                        "source": "cross_check",
                        "audit_id": rec_id,
                        "issue": "DB row_hash disagrees with secondary JSONL mirror.",
                    }
                )

        # Verify synced DB rows appear in JSONL mirror
        for r_id, row in db_index.items():
            if row.ledger_sync_state == "SYNCED" and r_id not in seen_jsonl_ids:
                mirror_missing_synced.append(r_id)
        if mirror_missing_synced:
            tamper_findings.append(
                {
                    "source": "cross_check",
                    "missing_ids": mirror_missing_synced[:10],
                    "issue": f"{len(mirror_missing_synced)} SYNCED DB audit records missing from secondary JSONL mirror.",
                }
            )

    if tamper_findings:
        overall_status = "TAMPER_DETECTED"
    elif trailing_crash_line is not None:
        overall_status = "RECOVERABLE_TRAILING_CRASH_TAIL"
    elif pending_mirror_rows:
        overall_status = "MIRROR_LAGGING_RECOVERABLE"
    else:
        overall_status = "INTACT"

    recovery_instructions = []
    if overall_status == "TAMPER_DETECTED":
        recovery_instructions = [
            "1. System placed into safe forensic READ-ONLY lockdown for sensitive mutations (HTTP 423).",
            "2. Preserve database snapshot and external audit_ledger.jsonl as forensic evidence before intervention.",
            "3. Inspect mismatch details via `python scripts/verify_audit.py --org-id <ORG_ID>` to isolate altered sequence ranges.",
            "4. Restore from last verified immutable backup or sign an incident recovery attestation with Org Admin + Case Auditor dual authorization.",
        ]
    elif overall_status in ("RECOVERABLE_TRAILING_CRASH_TAIL", "MIRROR_LAGGING_RECOVERABLE"):
        recovery_instructions = [
            "Run `python scripts/verify_audit.py --reconcile` (or invoke POST /api/v1/audit/reconcile as Admin) to safely trim an incomplete trailing crash line and flush PENDING_MIRROR DB rows."
        ]

    return {
        "status": overall_status,
        "organization_scope": organization_id or "ALL_ORGANIZATIONS",
        "db_row_count": len(rows),
        "jsonl_row_count": jsonl_row_count,
        "pending_mirror_count": len(pending_mirror_rows),
        "trailing_crash_line": trailing_crash_line,
        "mismatch_count": len(tamper_findings),
        "mismatch_details": tamper_findings,
        "mirror_note": "External audit_ledger.jsonl is an HMAC-authenticated secondary integrity mirror (not inherently tamper-proof against host root compromise); authoritative verification combines DB chain + HMAC.",
        "recovery_instructions": recovery_instructions,
        "verified_at": _iso_utc(datetime.now(timezone.utc)),
    }


def reconcile_audit_mirror(
    db: Session,
    *,
    organization_id: Optional[str] = None,
    ledger_path_override: Optional[Path] = None,
) -> dict[str, Any]:
    """Safely repair trailing crash artifacts (incomplete last line + trailing PENDING_MIRROR rows).

    Never masks mid-chain tamper findings: raises HTTPException 409 if TAMPER_DETECTED exists.
    """
    verification = verify_audit_chain(
        db,
        organization_id=organization_id,
        check_ledger_file=True,
        ledger_path_override=ledger_path_override,
    )
    if verification["status"] == "TAMPER_DETECTED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "TAMPER_DETECTED",
                "message": "Cannot auto-reconcile mid-chain tamper discrepancies. Follow incident recovery procedure.",
                "verification": verification,
            },
        )

    ledger_path = ledger_path_override or Path(get_settings().audit_ledger_path)
    trimmed_tail = False
    if verification["trailing_crash_line"] is not None and ledger_path.exists():
        with _LEDGER_FILE_LOCK:
            lines = ledger_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if lines:
                lines.pop()
                content = "\n".join(lines) + ("\n" if lines else "")
                ledger_path.write_text(content, encoding="utf-8")
                trimmed_tail = True

    stmt = select(AuditLog).where(AuditLog.ledger_sync_state == "PENDING_MIRROR")
    if organization_id:
        stmt = stmt.where(AuditLog.organization_id == organization_id)
    pending_rows = db.execute(stmt.order_by(AuditLog.sequence_number.asc())).scalars().all()

    appended = 0
    if pending_rows:
        existing_ids: set[str] = set()
        if ledger_path.exists():
            for line in ledger_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    existing_ids.add(str(json.loads(line).get("id", "")))
                except json.JSONDecodeError:
                    continue

        records_to_write: list[dict[str, Any]] = []
        synced_ids: list[str] = []
        for row in pending_rows:
            synced_ids.append(row.id)
            if row.id not in existing_ids:
                records_to_write.append(_mirror_record_from_entry(row, _iso_utc(row.created_at)))
        if records_to_write:
            _append_mirror_lines(ledger_path, records_to_write)
            appended = len(records_to_write)

        db.execute(
            update(AuditLog).where(AuditLog.id.in_(synced_ids)).values(ledger_sync_state="SYNCED")
        )
        db.commit()

    return {
        "trimmed_trailing_crash_line": trimmed_tail,
        "reconciled_pending_rows": appended,
        "post_reconcile_status": verify_audit_chain(
            db,
            organization_id=organization_id,
            check_ledger_file=True,
            ledger_path_override=ledger_path_override,
        ),
    }


def require_intact_audit_chain(
    db: Session,
    *,
    organization_id: Optional[str] = None,
    operation_name: str = "sensitive_operation",
) -> None:
    """Block sensitive mutations when TAMPER_DETECTED is active, while preserving safe read-only GET access."""
    result = verify_audit_chain(db, organization_id=organization_id, check_ledger_file=True)
    if result["status"] == "TAMPER_DETECTED":
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail={
                "error": "TAMPER_DETECTED",
                "blocked_operation": operation_name,
                "message": (
                    "Audit ledger integrity check detected tampering. Sensitive write/approval operations are locked "
                    "to protect chain-of-custody; safe read-only forensic inspection and /api/v1/audit/verify remain available."
                ),
                "mismatch_details": result["mismatch_details"],
                "recovery_instructions": result["recovery_instructions"],
            },
        )
