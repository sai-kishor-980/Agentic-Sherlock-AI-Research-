"""Tests for Physical Source-Locator Verification, Bitstream Re-Reading, and Provenance Coverage."""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import uuid

import pytest
from sqlalchemy.orm import sessionmaker

from app.core.rbac import Role
from app.core.security import hash_password
from app.db.base import Base
from app.db.session import build_engine
from app.models.entities import (
    Case,
    EvidenceItem,
    InvestigationJob,
    NormalizedArtifactRecord,
    Organization,
    ScenarioType,
    User,
)
from app.services.xai_inspector import (
    audit_case_grounding_coverage,
    verify_physical_source_locator,
)


def _setup_physical_test_env(tmp_path: Path):
    db_path = tmp_path / "phys_test.db"
    engine = build_engine(f"sqlite:///{db_path.as_posix()}")
    Base.metadata.create_all(bind=engine)
    SessionCls = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    db = SessionCls()

    org = Organization(id=str(uuid.uuid4()), name="Phys Lab", slug="phys-lab")
    db.add(org)
    db.flush()

    lead = User(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        email="lead@phys.local",
        full_name="Phys Lead",
        password_hash=hash_password("Pass123!"),
        role=Role.LEAD_INVESTIGATOR,
    )
    db.add(lead)
    db.flush()

    case = Case(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_number="CASE-PHYS-001",
        title="Physical Locator Test Case",
        scenario_type=ScenarioType.PHISHING,
        created_by_id=lead.id,
    )
    db.add(case)
    db.flush()

    # Create dummy raw binary evidence (1024 bytes)
    # Header: 128 bytes of 0xAA, Slice: 64 bytes of known message, Rest: 0x55
    raw_file = tmp_path / "sample_disk.raw"
    header_bytes = b"\xAA" * 128
    slice_content = b"FORENSIC_AUTHENTIC_BYTE_SLICE_FOR_VERIFICATION_TESTING_DATA_0123"  # 64 bytes
    assert len(slice_content) == 64
    trailer_bytes = b"\x55" * (1024 - 128 - 64)
    raw_file.write_bytes(header_bytes + slice_content + trailer_bytes)
    file_sha = hashlib.sha256(raw_file.read_bytes()).hexdigest()

    ev = EvidenceItem(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_uid="EV-PHYS-01",
        filename="sample_disk.raw",
        detected_type="disk",
        file_size_bytes=1024,
        sha256=file_sha,
        original_storage_path=str(raw_file),
        working_copy_path=str(raw_file),
        examination_authorized=True,
        registered_by_id=lead.id,
    )
    db.add(ev)
    db.flush()

    job = InvestigationJob(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        job_type="investigation",
        created_by_id=lead.id,
    )
    db.add(job)
    db.flush()

    return db, org, lead, case, ev, job, raw_file, slice_content


def test_physical_locator_valid_bitstream_verification(tmp_path: Path):
    db, org, lead, case, ev, job, raw_file, slice_content = _setup_physical_test_env(tmp_path)

    slice_sha = hashlib.sha256(slice_content).hexdigest()
    art = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="disk",
        artifact_type="disk_filesystem_entry",
        source_filename=ev.filename,
        source_hash=ev.sha256,
        source_locator="disk:offset=128,len=64,id=rec_01",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        summary="Sector 1 filesystem record",
        payload={
            "_physical_locator": {
                "grounding_tier": "PHYSICALLY_GROUNDED",
                "parent_sha256": ev.sha256,
                "byte_offset": 128,
                "byte_length": 64,
                "record_id": "rec_01",
                "source_byte_sha256": slice_sha,
            }
        },
    )
    db.add(art)
    db.flush()

    res = verify_physical_source_locator(db, artifact=art, working_copy_override=raw_file)
    assert res["physical_verified"] is True
    assert res["verification_status"] == "VERIFIED_BITSTREAM_MATCH"
    assert res["parent_integrity_verified"] is True
    assert res["byte_offset"] == 128
    assert res["byte_length"] == 64
    assert res["source_byte_sha256"] == slice_sha
    assert res["shannon_entropy"] > 0.0


def test_physical_locator_bitstream_tampering_detection(tmp_path: Path):
    db, org, lead, case, ev, job, raw_file, slice_content = _setup_physical_test_env(tmp_path)

    slice_sha = hashlib.sha256(slice_content).hexdigest()
    art = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="disk",
        artifact_type="disk_filesystem_entry",
        source_filename=ev.filename,
        source_hash=ev.sha256,
        source_locator="disk:offset=128,len=64,id=rec_01",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        summary="Sector 1 filesystem record",
        payload={
            "_physical_locator": {
                "grounding_tier": "PHYSICALLY_GROUNDED",
                "parent_sha256": ev.sha256,
                "byte_offset": 128,
                "byte_length": 64,
                "record_id": "rec_01",
                "source_byte_sha256": slice_sha,
            }
        },
    )
    db.add(art)
    db.flush()

    # Tamper 1 byte within the slice on a clone of the working copy
    tampered_file = tmp_path / "tampered.raw"
    data = bytearray(raw_file.read_bytes())
    data[130] = data[130] ^ 0xFF  # Flip byte at offset 130
    tampered_file.write_bytes(data)

    # If parent hash is updated to match clone to test slice-level tamper detection specifically
    art.source_hash = hashlib.sha256(data).hexdigest()
    db.flush()

    res = verify_physical_source_locator(db, artifact=art, working_copy_override=tampered_file)
    assert res["physical_verified"] is False
    assert res["verification_status"] == "BITSTREAM_TAMPER_DETECTED"
    assert res["expected_byte_sha256"] == slice_sha
    assert res["actual_byte_sha256"] != slice_sha


def test_physical_locator_parent_integrity_tampering(tmp_path: Path):
    db, org, lead, case, ev, job, raw_file, slice_content = _setup_physical_test_env(tmp_path)

    slice_sha = hashlib.sha256(slice_content).hexdigest()
    art = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="disk",
        artifact_type="disk_filesystem_entry",
        source_filename=ev.filename,
        source_hash=ev.sha256,
        source_locator="disk:offset=128,len=64,id=rec_01",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        summary="Sector 1 filesystem record",
        payload={
            "_physical_locator": {
                "grounding_tier": "PHYSICALLY_GROUNDED",
                "parent_sha256": ev.sha256,
                "byte_offset": 128,
                "byte_length": 64,
                "record_id": "rec_01",
                "source_byte_sha256": slice_sha,
            }
        },
    )
    db.add(art)
    db.flush()

    # Tamper working copy so parent hash does not match artifact.source_hash
    tampered_file = tmp_path / "tampered_parent.raw"
    tampered_file.write_bytes(b"\x00" * 1024)

    res = verify_physical_source_locator(db, artifact=art, working_copy_override=tampered_file)
    assert res["physical_verified"] is False
    assert res["parent_integrity_verified"] is False
    assert res["verification_status"] == "PARENT_INTEGRITY_TAMPERED"


def test_physical_locator_invalid_offset_bounds(tmp_path: Path):
    db, org, lead, case, ev, job, raw_file, slice_content = _setup_physical_test_env(tmp_path)

    # Offset 2000 in a 1024-byte file
    art = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="disk",
        artifact_type="disk_filesystem_entry",
        source_filename=ev.filename,
        source_hash=ev.sha256,
        source_locator="disk:offset=2000,len=64,id=rec_out_of_bounds",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        summary="Out of bounds record",
        payload={
            "_physical_locator": {
                "grounding_tier": "PHYSICALLY_GROUNDED",
                "parent_sha256": ev.sha256,
                "byte_offset": 2000,
                "byte_length": 64,
                "record_id": "rec_out_of_bounds",
                "source_byte_sha256": "f" * 64,
            }
        },
    )
    db.add(art)
    db.flush()

    res = verify_physical_source_locator(db, artifact=art, working_copy_override=raw_file)
    assert res["physical_verified"] is False
    assert res["verification_status"] == "INVALID_OFFSET_BOUNDS"
    assert "exceeds working copy size" in res["error"]


def test_logical_provenance_only_reported_as_unavailable(tmp_path: Path):
    db, org, lead, case, ev, job, raw_file, slice_content = _setup_physical_test_env(tmp_path)

    # Parsed JSON artifact with logical provenance only
    art = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="network",
        artifact_type="pcap_dns_query",
        source_filename=ev.filename,
        source_hash=ev.sha256,
        source_locator="pcap:dns[0]",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        summary="DNS query",
        payload={
            "_physical_locator": {
                "grounding_tier": "LOGICAL_PROVENANCE_ONLY",
                "parent_sha256": ev.sha256,
                "record_id": "pcap:dns[0]",
                "byte_offset": None,
                "byte_length": None,
                "source_byte_sha256": None,
                "reason": "Scapy packet stream abstraction; logical provenance preserved.",
            }
        },
    )
    db.add(art)
    db.flush()

    res = verify_physical_source_locator(db, artifact=art, working_copy_override=raw_file)
    assert res["physical_verified"] is False
    assert res["grounding_tier"] == "LOGICAL_PROVENANCE_ONLY"
    assert res["verification_status"] == "VERIFICATION_UNAVAILABLE"
    assert res["parent_integrity_verified"] is True
    assert "logical provenance" in res["reason"].lower()


def test_audit_case_grounding_coverage_separate_reporting(tmp_path: Path):
    db, org, lead, case, ev, job, raw_file, slice_content = _setup_physical_test_env(tmp_path)

    slice_sha = hashlib.sha256(slice_content).hexdigest()

    # 1 physically grounded artifact
    art_phys = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="disk",
        artifact_type="disk_filesystem_entry",
        source_filename=ev.filename,
        source_hash=ev.sha256,
        source_locator="disk:offset=128,len=64,id=rec_01",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        summary="Sector 1 record",
        payload={
            "_physical_locator": {
                "grounding_tier": "PHYSICALLY_GROUNDED",
                "parent_sha256": ev.sha256,
                "byte_offset": 128,
                "byte_length": 64,
                "record_id": "rec_01",
                "source_byte_sha256": slice_sha,
            }
        },
    )

    # 2 logical provenance only artifacts
    art_log1 = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="logs",
        artifact_type="evtx_logon",
        source_filename=ev.filename,
        source_hash=ev.sha256,
        source_locator="evtx:sec.evtx:4624[0]",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        summary="Logon event",
        payload={"_physical_locator": {"grounding_tier": "LOGICAL_PROVENANCE_ONLY", "parent_sha256": ev.sha256}},
    )
    art_log2 = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="registry",
        artifact_type="registry_key",
        source_filename=ev.filename,
        source_hash=ev.sha256,
        source_locator="registry:SYSTEM:Run[0]",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        summary="Run key",
        payload={"_physical_locator": {"grounding_tier": "LOGICAL_PROVENANCE_ONLY", "parent_sha256": ev.sha256}},
    )
    db.add_all([art_phys, art_log1, art_log2])
    db.flush()

    cov = audit_case_grounding_coverage(db, case=case)
    assert cov["total_artifacts"] == 3
    assert cov["logical_provenance_count"] == 3
    assert cov["logical_provenance_rate"] == 1.0  # 100% logical provenance coverage
    assert cov["physical_verified_count"] == 1
    assert cov["physical_verification_rate"] == 0.3333  # 33.33% physical bitstream coverage
    assert cov["unavailable_physical_count"] == 2
