"""Tests for Runtime Governance Gates: Finding-Reference Validity (Gamma_ref) and Unsupported Claims (Gamma_unsup)."""

from datetime import datetime, timezone
from pathlib import Path
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker

from app.core.rbac import Role
from app.core.security import hash_password
from app.db.base import Base
from app.db.session import build_engine
from app.models.entities import (
    AgentExecution,
    Case,
    EvidenceItem,
    ExecutionState,
    InvestigationJob,
    NormalizedArtifactRecord,
    Organization,
    ScenarioType,
    User,
)
from app.services.sis_service import (
    approve_sis_version,
    build_new_sis_version,
    evaluate_finding_reference_and_claim_governance,
)


def _setup_test_env(tmp_path: Path):
    db_path = tmp_path / "gov_test.db"
    engine = build_engine(f"sqlite:///{db_path.as_posix()}")
    Base.metadata.create_all(bind=engine)
    SessionCls = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    db = SessionCls()

    org = Organization(id=str(uuid.uuid4()), name="Gov Lab", slug="gov-lab")
    db.add(org)
    db.flush()

    lead = User(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        email="lead@gov.local",
        full_name="Gov Lead",
        password_hash=hash_password("Pass123!"),
        role=Role.LEAD_INVESTIGATOR,
    )
    db.add(lead)
    db.flush()

    case = Case(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_number="CASE-GOV-001",
        title="Governance Validation Case",
        scenario_type=ScenarioType.PHISHING,
        created_by_id=lead.id,
    )
    db.add(case)
    db.flush()

    ev = EvidenceItem(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_uid="EV-001",
        filename="traffic.pcap",
        detected_type="pcap",
        file_size_bytes=2048,
        sha256="1" * 64,
        original_storage_path=str(tmp_path / "traffic.pcap"),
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

    art1 = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="network",
        artifact_type="pcap_dns_query",
        source_filename="traffic.pcap",
        source_hash="1" * 64,
        source_locator="pcap:dns[0]",
        extraction_tool="test_tool",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        event_timestamp=datetime(2026, 11, 10, 10, 0, 0, tzinfo=timezone.utc),
        summary="DNS query to malicious.domain",
        payload={"query": "malicious.domain"},
    )
    art2 = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="network",
        artifact_type="pcap_http_request",
        source_filename="traffic.pcap",
        source_hash="1" * 64,
        source_locator="pcap:http[0]",
        extraction_tool="test_tool",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        event_timestamp=datetime(2026, 11, 10, 10, 1, 0, tzinfo=timezone.utc),
        summary="HTTP POST to malicious.domain/login",
        payload={"host": "malicious.domain"},
    )
    db.add_all([art1, art2])
    db.flush()

    return db, org, lead, case, ev, job, [art1, art2]


def test_governance_positive_gate_pass(tmp_path: Path):
    db, org, lead, case, ev, job, arts = _setup_test_env(tmp_path)

    # 100% valid findings and claims
    findings = [
        {
            "finding_id": "f-1",
            "title": "DNS Query Observed",
            "statement": "Host made DNS request to malicious.domain",
            "supporting_artifact_ids": [arts[0].id],
            "supporting_evidence_ids": [ev.id],
            "source_locator": arts[0].source_locator,
        },
        {
            "finding_id": "f-2",
            "title": "HTTP Connection Established",
            "statement": "Host established HTTP connection",
            "supporting_artifact_ids": [arts[1].id],
            "supporting_evidence_ids": [ev.id],
            "source_locator": arts[1].source_locator,
        },
    ]
    claims = [
        {
            "claim_id": "c-1",
            "claim": "DNS communication preceded HTTP POST",
            "supporting_artifact_ids": [arts[0].id, arts[1].id],
            "supporting_evidence_ids": [ev.id],
        }
    ]

    gov = evaluate_finding_reference_and_claim_governance(db, case=case, findings=findings, claims=claims)
    assert gov["governance_gates_passed"] is True
    assert gov["gamma_ref"] == 1.0
    assert gov["gamma_unsup"] == 0.0
    assert len(gov["cross_case_violations"]) == 0
    assert gov["reference_governance_status"] == "PASSED"
    assert gov["unsupported_claim_governance_status"] == "PASSED"


def test_governance_negative_gamma_ref_violation(tmp_path: Path):
    db, org, lead, case, ev, job, arts = _setup_test_env(tmp_path)

    # 10 findings: 8 valid, 2 invalid references (8/10 = 0.80 < 0.95 threshold)
    findings = []
    for i in range(8):
        findings.append(
            {
                "finding_id": f"f-valid-{i}",
                "statement": "Valid observation",
                "supporting_artifact_ids": [arts[0].id],
                "supporting_evidence_ids": [ev.id],
                "source_locator": arts[0].source_locator,
            }
        )
    # 2 invalid findings: one with fake ID, one without locator
    findings.append(
        {
            "finding_id": "f-invalid-1",
            "statement": "Hallucinated artifact",
            "supporting_artifact_ids": [str(uuid.uuid4())],
            "supporting_evidence_ids": [ev.id],
            "source_locator": "pcap:fake[99]",
        }
    )
    findings.append(
        {
            "finding_id": "f-invalid-2",
            "statement": "Missing locator",
            "supporting_artifact_ids": [arts[0].id],
            "supporting_evidence_ids": [ev.id],
            "source_locator": "",
        }
    )

    claims = [{"claim_id": "c-1", "supporting_artifact_ids": [arts[0].id], "supporting_evidence_ids": [ev.id]}]
    gov = evaluate_finding_reference_and_claim_governance(db, case=case, findings=findings, claims=claims)

    assert gov["governance_gates_passed"] is False
    assert gov["gamma_ref"] == 0.80
    assert gov["reference_governance_status"] == "FAILED"
    assert len(gov["invalid_findings"]) == 2


def test_governance_negative_gamma_unsup_violation(tmp_path: Path):
    db, org, lead, case, ev, job, arts = _setup_test_env(tmp_path)

    findings = [
        {
            "finding_id": "f-1",
            "statement": "Valid observation",
            "supporting_artifact_ids": [arts[0].id],
            "supporting_evidence_ids": [ev.id],
            "source_locator": arts[0].source_locator,
        }
    ]

    # 10 claims: 8 supported, 2 unsupported (2/10 = 0.20 > 0.05 threshold)
    claims = []
    for i in range(8):
        claims.append(
            {"claim_id": f"c-supp-{i}", "supporting_artifact_ids": [arts[0].id], "supporting_evidence_ids": [ev.id]}
        )
    claims.append({"claim_id": "c-unsup-1", "supporting_artifact_ids": [], "supporting_evidence_ids": []})
    claims.append(
        {
            "claim_id": "c-unsup-2",
            "supporting_artifact_ids": [str(uuid.uuid4())],
            "supporting_evidence_ids": [str(uuid.uuid4())],
        }
    )

    gov = evaluate_finding_reference_and_claim_governance(db, case=case, findings=findings, claims=claims)
    assert gov["governance_gates_passed"] is False
    assert gov["gamma_unsup"] == 0.20
    assert gov["unsupported_claim_governance_status"] == "FAILED"
    assert gov["unsupported_claims_count"] == 2


def test_governance_cross_case_isolation_violation(tmp_path: Path):
    db, org, lead, case_a, ev_a, job_a, arts_a = _setup_test_env(tmp_path)

    # Create Case B with its own evidence and artifact
    case_b = Case(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_number="CASE-GOV-002",
        title="Case B",
        scenario_type=ScenarioType.RANSOMWARE,
        created_by_id=lead.id,
    )
    db.add(case_b)
    db.flush()

    job_b = InvestigationJob(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_b.id,
        job_type="investigation",
        created_by_id=lead.id,
    )
    db.add(job_b)
    db.flush()

    art_b = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_b.id,
        evidence_id=ev_a.id,
        job_id=job_b.id,
        artifact_domain="disk",
        artifact_type="mft_record",
        source_filename="mft.raw",
        source_hash="2" * 64,
        source_locator="mft:record[10]",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=datetime.now(timezone.utc),
        extraction_status="COMPLETED",
        summary="MFT in Case B",
        payload={},
    )
    db.add(art_b)
    db.flush()

    # Finding in Case A citations art_b (from Case B)
    findings = [
        {
            "finding_id": "f-cross",
            "statement": "Leaked cross-case telemetry",
            "supporting_artifact_ids": [art_b.id],
            "supporting_evidence_ids": [ev_a.id],
            "source_locator": art_b.source_locator,
        }
    ]
    claims = [{"claim_id": "c-cross", "supporting_artifact_ids": [art_b.id], "supporting_evidence_ids": [ev_a.id]}]

    gov = evaluate_finding_reference_and_claim_governance(db, case=case_a, findings=findings, claims=claims)
    assert gov["governance_gates_passed"] is False
    assert len(gov["cross_case_violations"]) >= 1
    assert "cross-case" in gov["cross_case_violations"][0].lower()


def test_governance_empty_inputs_rejected(tmp_path: Path):
    db, org, lead, case, ev, job, arts = _setup_test_env(tmp_path)

    # Empty findings and empty claims must not award 1.0 perfect scores
    gov = evaluate_finding_reference_and_claim_governance(db, case=case, findings=[], claims=[])
    assert gov["governance_gates_passed"] is False
    assert gov["gamma_ref"] == 0.0
    assert gov["gamma_unsup"] == 1.0
    assert gov["reference_governance_status"] == "NO_EVALUATION_INPUTS"
    assert gov["unsupported_claim_governance_status"] == "NO_EVALUATION_INPUTS"


def test_governance_boundary_thresholds(tmp_path: Path):
    db, org, lead, case, ev, job, arts = _setup_test_env(tmp_path)

    # 20 findings: 19 valid, 1 invalid = 19/20 = 0.95 -> EXACT BOUNDARY PASS
    findings_95 = []
    for i in range(19):
        findings_95.append(
            {
                "finding_id": f"f-{i}",
                "statement": "ok",
                "supporting_artifact_ids": [arts[0].id],
                "supporting_evidence_ids": [ev.id],
                "source_locator": arts[0].source_locator,
            }
        )
    findings_95.append(
        {
            "finding_id": "f-fail",
            "statement": "missing loc",
            "supporting_artifact_ids": [arts[0].id],
            "supporting_evidence_ids": [ev.id],
            "source_locator": "",
        }
    )

    # 20 claims: 1 unsupported = 1/20 = 0.05 -> EXACT BOUNDARY PASS
    claims_05 = []
    for i in range(19):
        claims_05.append({"claim_id": f"c-{i}", "supporting_artifact_ids": [arts[0].id], "supporting_evidence_ids": [ev.id]})
    claims_05.append({"claim_id": "c-unsup", "supporting_artifact_ids": [], "supporting_evidence_ids": []})

    gov_pass = evaluate_finding_reference_and_claim_governance(db, case=case, findings=findings_95, claims=claims_05)
    assert gov_pass["gamma_ref"] == 0.95
    assert gov_pass["gamma_unsup"] == 0.05
    assert gov_pass["governance_gates_passed"] is True

    # Now make it 18/20 = 0.90 -> BOUNDARY FAIL
    findings_95[0]["source_locator"] = ""
    gov_fail = evaluate_finding_reference_and_claim_governance(db, case=case, findings=findings_95, claims=claims_05)
    assert gov_fail["gamma_ref"] == 0.90
    assert gov_fail["governance_gates_passed"] is False


def test_approve_sis_version_blocks_on_governance_violation(tmp_path: Path):
    db, org, lead, case, ev, job, arts = _setup_test_env(tmp_path)

    # Synthesize SIS with an agent run
    exec_record = AgentExecution(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        job_id=job.id,
        agent_name="network_agent",
        version=1,
        status=ExecutionState.COMPLETED,
        provider="local_test",
        structured_output={
            "deterministic_findings": [
                {
                    "finding_id": "f-bad",
                    "title": "Bad Finding",
                    "statement": "Bad finding missing locator and invalid ref",
                    "supporting_artifact_ids": [str(uuid.uuid4())],
                    "supporting_evidence_ids": [ev.id],
                    "source_locator": "",
                }
            ]
        },
    )
    db.add(exec_record)
    db.flush()

    sis = build_new_sis_version(db, case=case, actor=lead)
    assert sis.state_payload["governance_metrics"]["governance_gates_passed"] is False

    with pytest.raises(HTTPException) as exc_info:
        approve_sis_version(db, sis=sis, actor=lead)

    assert exc_info.value.status_code == 409
    assert exc_info.value.detail["error"] == "GOVERNANCE_GATE_VIOLATION"
