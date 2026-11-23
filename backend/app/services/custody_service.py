"""Forensic custody, hashing, AES-256-GCM envelope encryption, and working-copy isolation service."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.vault_crypto import (
    VaultConfigurationError,
    VaultIntegrityError,
    load_vault_keyring,
)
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
    if (
        name_lower in {"sam", "system", "software", "security", "default", "ntuser.dat", "usrclass.dat", "amcache.hve"}
        or name_lower.endswith("_ntuser.dat")
    ):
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


def compute_multi_hashes(path: Path, *, include_md5: bool = False, chunk_size: int = 1024 * 1024) -> dict[str, str]:
    """Compute SHA-256, SHA-512, SHA3-256, BLAKE2b (and optional legacy MD5) in a single pass."""
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    h3 = hashlib.sha3_256()
    hb2 = hashlib.blake2b(digest_size=32)
    hmd5 = hashlib.md5() if include_md5 else None
    with open(path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            h256.update(chunk)
            h512.update(chunk)
            h3.update(chunk)
            hb2.update(chunk)
            if hmd5 is not None:
                hmd5.update(chunk)
    out = {
        "sha256": h256.hexdigest(),
        "sha512": h512.hexdigest(),
        "sha3_256": h3.hexdigest(),
        "blake2b": hb2.hexdigest(),
    }
    if hmd5 is not None:
        out["md5"] = hmd5.hexdigest()
    return out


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
    include_md5: bool = False,
) -> EvidenceItem:
    """Register evidence into immutable original vault (AES-256-GCM encrypted when enabled), compute hashes & working copy."""
    settings = get_settings()
    safe_name = _safe_filename(filename)
    existing_count = db.execute(
        select(func.count(EvidenceItem.id)).where(EvidenceItem.case_id == case.id)
    ).scalar_one()
    evidence_uid = f"EVD-{existing_count + 1:03d}"
    item_uuid = str(uuid.uuid4())

    vault_dir = settings.evidence_storage_root / case.organization_id / case.id / item_uuid / "original"
    vault_dir.mkdir(parents=True, exist_ok=True)

    encrypt_enabled = settings.effective_vault_encryption_enabled()
    keyring = load_vault_keyring(settings) if encrypt_enabled else None

    if encrypt_enabled:
        vault_file = vault_dir / f"{safe_name}.vault.enc"
        if keyring is None:
            raise VaultConfigurationError("Vault encryption is enabled, but no valid 256-bit KEK was loaded.")
        enc_res = keyring.encrypt_stream_to_path(
            source_stream=stream,
            dest_path=vault_file,
            evidence_id=item_uuid,
            include_md5=include_md5,
        )
        sha256_hex = enc_res.plaintext_sha256
        additional_hashes = enc_res.additional_hashes
        total_bytes = enc_res.file_size_bytes
        is_encrypted = True
        vault_key_id = enc_res.key_id
        wrapped_dek = enc_res.wrapped_dek
        ciphertext_sha256 = enc_res.ciphertext_sha256
        vault_hmac = enc_res.vault_hmac
    else:
        vault_file = vault_dir / safe_name
        h256 = hashlib.sha256()
        h512 = hashlib.sha512()
        h3 = hashlib.sha3_256()
        hb2 = hashlib.blake2b(digest_size=32)
        hmd5 = hashlib.md5() if include_md5 else None
        total_bytes = 0
        with open(vault_file, "wb") as out:
            while chunk := stream.read(1024 * 1024):
                out.write(chunk)
                h256.update(chunk)
                h512.update(chunk)
                h3.update(chunk)
                hb2.update(chunk)
                if hmd5 is not None:
                    hmd5.update(chunk)
                total_bytes += len(chunk)
        sha256_hex = h256.hexdigest()
        additional_hashes = {
            "sha512": h512.hexdigest(),
            "sha3_256": h3.hexdigest(),
            "blake2b": hb2.hexdigest(),
        }
        if hmd5 is not None:
            additional_hashes["md5"] = hmd5.hexdigest()
        is_encrypted = False
        vault_key_id = None
        wrapped_dek = None
        ciphertext_sha256 = None
        vault_hmac = None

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
        additional_hashes=additional_hashes,
        is_encrypted_at_rest=is_encrypted,
        vault_key_id=vault_key_id,
        wrapped_dek=wrapped_dek,
        ciphertext_sha256=ciphertext_sha256,
        vault_hmac=vault_hmac,
        original_storage_path=str(vault_file),
        original_source_path=original_source_path,
        custody_status="PRESERVED_ENCRYPTED" if is_encrypted else "PRESERVED",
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
            details={
                "filename": safe_name,
                "size_bytes": total_bytes,
                "source_kind": source_kind,
                "encrypted_at_rest": is_encrypted,
                "vault_key_id": vault_key_id,
            },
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
            details={
                "method": "envelope_aes256_gcm+multi_hash" if is_encrypted else "multi_hash_ingest",
                "ciphertext_sha256": ciphertext_sha256,
                "additional_hashes": additional_hashes,
                "verified": True,
            },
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
        metadata={
            "evidence_uid": evidence_uid,
            "sha256": sha256_hex,
            "ciphertext_sha256": ciphertext_sha256,
            "is_encrypted_at_rest": is_encrypted,
            "vault_key_id": vault_key_id,
            "detected_type": detected,
        },
    )
    return evidence


def _require_keyring_for_encrypted_item(evidence: EvidenceItem) -> Any:
    settings = get_settings()
    # Build keyring from configured KEKs even if env toggled later, to allow decrypting historical encrypted items
    keyring = load_vault_keyring(settings)
    if keyring is None:
        raise VaultConfigurationError(
            f"Evidence {evidence.evidence_uid} is encrypted at rest under key '{evidence.vault_key_id}', "
            "but no vault KEK keyring is currently configured."
        )
    return keyring


def ensure_working_copy(db: Session, *, evidence: EvidenceItem, actor: User) -> Path:
    """Create or verify a dedicated writable working copy separate from the immutable/encrypted original."""
    settings = get_settings()
    original_path = Path(evidence.original_storage_path)
    if not original_path.exists():
        raise FileNotFoundError(f"Original preserved evidence missing: {original_path}")

    working_dir = settings.case_workspace_root / evidence.organization_id / evidence.case_id / evidence.id / "working"
    working_dir.mkdir(parents=True, exist_ok=True)
    working_file = working_dir / evidence.filename

    if not working_file.exists():
        if evidence.is_encrypted_at_rest:
            if not evidence.wrapped_dek or not evidence.vault_key_id:
                raise VaultIntegrityError(f"Missing wrapped DEK metadata for encrypted evidence {evidence.evidence_uid}.")
            keyring = _require_keyring_for_encrypted_item(evidence)
            _, observed = keyring.decrypt_to_path(
                encrypted_path=original_path,
                dest_path=working_file,
                evidence_id=evidence.id,
                wrapped_dek=evidence.wrapped_dek,
                key_id=evidence.vault_key_id,
                expected_ciphertext_sha256=evidence.ciphertext_sha256,
                expected_plaintext_sha256=evidence.sha256,
            )
            action_name = "WORKING_COPY_DECRYPTED"
        else:
            shutil.copy2(original_path, working_file)
            observed = compute_sha256(working_file)
            if observed != evidence.sha256:
                working_file.unlink(missing_ok=True)
                raise ValueError(f"Working copy SHA-256 mismatch for {evidence.evidence_uid}")
            action_name = "WORKING_COPY_CREATED"

        try:
            os.chmod(working_file, stat.S_IREAD | stat.S_IWRITE)
        except OSError:
            pass
        evidence.working_copy_path = str(working_file)
        evidence.custody_status = "WORKING_COPY_READY"
        db.add(
            CustodyEvent(
                organization_id=evidence.organization_id,
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                action=action_name,
                actor_id=actor.id,
                sha256_observed=observed,
                details={"working_copy_path": str(working_file), "from_encrypted_vault": evidence.is_encrypted_at_rest},
            )
        )
    return working_file


def verify_evidence_integrity(db: Session, *, evidence: EvidenceItem, actor: User) -> dict[str, Any]:
    """Independently verify ciphertext integrity, decrypted plaintext SHA-256, and isolated working copy."""
    orig_path = Path(evidence.original_storage_path)
    observed_ct_hash: Optional[str] = None
    ciphertext_intact: Optional[bool] = None
    failure_reason: Optional[str] = None

    if evidence.is_encrypted_at_rest:
        if not orig_path.exists():
            orig_hash = "MISSING"
            orig_ok = False
            ciphertext_intact = False
            failure_reason = "Encrypted vault artifact missing."
        else:
            observed_ct_hash = compute_sha256(orig_path)
            ct_digest_ok = (
                bool(evidence.ciphertext_sha256)
                and observed_ct_hash == evidence.ciphertext_sha256
            )
            try:
                keyring = _require_keyring_for_encrypted_item(evidence)
                hmac_ok = True
                if evidence.vault_hmac and evidence.ciphertext_sha256:
                    hmac_ok = keyring.verify_vault_hmac(
                        expected_hmac=evidence.vault_hmac,
                        evidence_id=evidence.id,
                        ciphertext_sha256=observed_ct_hash,
                        plaintext_sha256=evidence.sha256,
                    )
                _, observed_pt = keyring.decrypt_to_path(
                    encrypted_path=orig_path,
                    dest_path=None,
                    evidence_id=evidence.id,
                    wrapped_dek=evidence.wrapped_dek or "",
                    key_id=evidence.vault_key_id or "",
                    expected_ciphertext_sha256=evidence.ciphertext_sha256,
                    expected_plaintext_sha256=evidence.sha256,
                )
                orig_hash = observed_pt
                ciphertext_intact = bool(ct_digest_ok and hmac_ok)
                orig_ok = bool(ciphertext_intact and observed_pt == evidence.sha256)
            except (VaultIntegrityError, VaultConfigurationError) as exc:
                orig_hash = "DECRYPT_INTEGRITY_FAILED"
                ciphertext_intact = ct_digest_ok if ct_digest_ok is False else False
                orig_ok = False
                failure_reason = str(exc)
    else:
        orig_hash = compute_sha256(orig_path) if orig_path.exists() else "MISSING"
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
            sha256_observed=orig_hash if len(orig_hash) <= 64 else orig_hash[:64],
            details={
                "original_intact": orig_ok,
                "working_copy_intact": work_ok,
                "is_encrypted_at_rest": evidence.is_encrypted_at_rest,
                "ciphertext_intact": ciphertext_intact,
                "failure_reason": failure_reason,
            },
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
        metadata={
            "original_intact": orig_ok,
            "working_copy_intact": work_ok,
            "ciphertext_intact": ciphertext_intact,
            "failure_reason": failure_reason,
        },
    )
    return {
        "evidence_id": evidence.id,
        "expected_sha256": evidence.sha256,
        "observed_original_sha256": orig_hash,
        "observed_working_sha256": work_hash,
        "original_intact": orig_ok,
        "working_copy_intact": work_ok,
        "is_encrypted_at_rest": evidence.is_encrypted_at_rest,
        "vault_key_id": evidence.vault_key_id,
        "expected_ciphertext_sha256": evidence.ciphertext_sha256,
        "observed_ciphertext_sha256": observed_ct_hash,
        "ciphertext_intact": ciphertext_intact,
        "failure_reason": failure_reason,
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


def rotate_organization_vault_keys(
    db: Session,
    *,
    organization_id: str,
    actor: User,
    target_key_id: Optional[str] = None,
) -> dict[str, Any]:
    """Re-wrap encrypted evidence DEKs in organization_id under target_key_id (or active_key_id)."""
    settings = get_settings()
    keyring = load_vault_keyring(settings)
    if keyring is None:
        raise VaultConfigurationError("No vault KEK keyring configured; cannot rotate keys.")
    dest_key = target_key_id or keyring.active_key_id
    keyring.get_kek(dest_key)  # Validate destination KEK exists before updating rows

    items = db.execute(
        select(EvidenceItem).where(
            EvidenceItem.organization_id == organization_id,
            EvidenceItem.is_encrypted_at_rest == True,  # noqa: E712
        )
    ).scalars().all()

    rotated_ids: list[str] = []
    for item in items:
        if not item.wrapped_dek or not item.vault_key_id:
            continue
        if item.vault_key_id == dest_key:
            continue
        old_key = item.vault_key_id
        new_key, new_wrapped = keyring.rotate_wrapped_dek(
            wrapped_dek=item.wrapped_dek,
            evidence_id=item.id,
            current_key_id=old_key,
            target_key_id=dest_key,
        )
        item.vault_key_id = new_key
        item.wrapped_dek = new_wrapped
        rotated_ids.append(item.id)
        db.add(
            CustodyEvent(
                organization_id=item.organization_id,
                case_id=item.case_id,
                evidence_id=item.id,
                action="KEY_ROTATED",
                actor_id=actor.id,
                sha256_observed=item.sha256,
                details={"previous_key_id": old_key, "new_key_id": new_key},
            )
        )

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="vault.rotate_key",
        resource_type="vault_keyring",
        resource_id=dest_key,
        metadata={"rotated_count": len(rotated_ids), "target_key_id": dest_key},
    )
    return {
        "organization_id": organization_id,
        "target_key_id": dest_key,
        "rotated_evidence_count": len(rotated_ids),
        "rotated_evidence_ids": rotated_ids,
        "available_key_ids": keyring.key_ids,
    }
