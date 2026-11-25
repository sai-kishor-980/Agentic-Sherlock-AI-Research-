from datetime import datetime, timedelta, timezone
from pathlib import Path
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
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
from app.services.agent_orchestrator import (
    compute_case_evidence_version_hash,
    mark_prior_executions_stale,
    run_supervisor_and_agents,
)
from app.services.correlation_service import (
    EPISTEMIC_CAUSAL,
    EPISTEMIC_COINCIDENTAL,
    EPISTEMIC_CORRELATIONAL,
    compute_case_correlations,
)
from app.services.sis_service import (
    approve_sis_version,
    build_new_sis_version,
    validate_pre_sis_barrier,
)
from app.services.time_provenance import assess_timestamp_provenance
from workers.app.agents import FIVE_FORENSIC_AGENTS, validate_batch_assessments
from workers.app.supervisor import run_parallel_domain_agents


def _setup_db(tmp_path: Path):
    db_path = tmp_path / "phase2_test.db"
    engine = build_engine(f"sqlite:///{db_path.as_posix()}")
    Base.metadata.create_all(bind=engine)
    SessionCls = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    db = SessionCls()
    org = Organization(id=str(uuid.uuid4()), name="Phase2 Lab", slug="phase2-lab")
    db.add(org)
    db.flush()
    lead = User(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        email="lead@p2.local",
        full_name="Phase2 Lead",
        password_hash=hash_password("Pass123!"),
        role=Role.LEAD_INVESTIGATOR,
    )
    db.add(lead)
    db.flush()
    case = Case(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_number="CASE-P2-001",
        title="Epistemic & Barrier Validation",
        scenario_type=ScenarioType.RANSOMWARE,
        created_by_id=lead.id,
    )
    db.add(case)
    ev = EvidenceItem(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_uid="EV-001",
        filename="host.evtx",
        detected_type="eventlog",
        file_size_bytes=1024,
        sha256="a" * 64,
        original_storage_path=str(tmp_path / "orig.evtx"),
        examination_authorized=True,
        registered_by_id=lead.id,
    )
    job = InvestigationJob(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        job_type="EXTRACTION",
        status=ExecutionState.COMPLETED,
        version=1,
        created_by_id=lead.id,
    )
    db.add_all([case, ev, job])
    db.flush()
    return db, org, lead, case, ev, job


def test_timestamp_provenance_ambiguity_dst_drift_and_timestomp():
    # 1. Explicit UTC preserved
    dt_utc, p1, _ = assess_timestamp_provenance(
        raw_timestamp="2026-03-14T10:15:30.123456Z",
        existing_event_dt=None,
        artifact_domain="logs",
        artifact_type="evtx_process",
        source_filename="sec.evtx",
        payload={},
    )
    assert dt_utc is not None and dt_utc.tzinfo == timezone.utc
    assert p1["timezone_confidence"] == "EXACT_UTC"
    assert p1["precision"] == "MICROSECOND"

    # 2. Explicit offset (+05:30) converted while preserving raw string
    dt_off, p2, _ = assess_timestamp_provenance(
        raw_timestamp="2026-03-14T15:45:30+05:30",
        existing_event_dt=None,
        artifact_domain="email",
        artifact_type="email_headers",
        source_filename="mail.eml",
        payload={},
    )
    assert dt_off == datetime(2026, 3, 14, 10, 15, 30, tzinfo=timezone.utc)
    assert p2["timezone_confidence"] == "OFFSET_KNOWN"
    assert p2["raw_timestamp"] == "2026-03-14T15:45:30+05:30"

    # 3. FAT32 naive timestamp MUST NOT be coerced into UTC
    dt_fat, p3, lim3 = assess_timestamp_provenance(
        raw_timestamp="2026-03-14T10:15:30",
        existing_event_dt=None,
        artifact_domain="disk",
        artifact_type="file_entry",
        source_filename="usb_fat32.img",
        payload={"filesystem": "FAT32"},
    )
    assert dt_fat is None
    assert p3["timezone_confidence"] == "UNSPECIFIED"
    assert p3["filesystem_semantics"] == "FAT32_LOCAL_UNSPECIFIED"
    assert p3["precision"] == "TWO_SECOND"
    assert any("FAT32" in l for l in lim3)

    # 4. DST fold ambiguous timestamp stays segregated from UTC timeline
    dt_dst, p4, _ = assess_timestamp_provenance(
        raw_timestamp="2026-11-01T01:30:00",
        existing_event_dt=None,
        artifact_domain="logs",
        artifact_type="evtx",
        source_filename="sys.evtx",
        payload={"dst_ambiguous": True, "source_timezone": "America/New_York"},
    )
    assert dt_dst is None
    assert p4["timezone_confidence"] == "DST_AMBIGUOUS"

    # 5. NTFS $STANDARD_INFORMATION earlier than $FILE_NAME flags timestomping
    dt_ntfs, p5, lim5 = assess_timestamp_provenance(
        raw_timestamp="2026-03-14T12:00:00Z",
        existing_event_dt=None,
        artifact_domain="disk",
        artifact_type="mft_entry",
        source_filename="$MFT",
        payload={
            "si_created": "2024-01-01T00:00:00Z",
            "fn_created": "2026-03-14T12:00:00Z",
        },
    )
    assert dt_ntfs is not None
    assert p5["filesystem_semantics"] == "NTFS_UTC_100NS"
    assert p5["is_timestomp_suspect"] is True
    assert any("timestomping" in l.lower() for l in lim5)


def test_epistemic_process_lineage_pid_reuse_and_bare_pid_gates(tmp_path: Path):
    db, org, lead, case, ev, job = _setup_db(tmp_path)
    t0 = datetime(2026, 5, 1, 9, 0, 0, tzinfo=timezone.utc)

    # Scenario A: PID 4400 reused across svchost.exe and malware.exe; bare PPID=4400 must be REJECTED (COINCIDENTAL_NOISE)
    p_orig = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="logs",
        artifact_type="evtx_process",
        source_filename="sec.evtx",
        source_hash=ev.sha256,
        source_locator="rec:1",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0,
        summary="svchost.exe PID 4400",
        payload={"pid": 4400, "process_name": r"C:\Windows\System32\svchost.exe", "create_time": t0.isoformat()},
    )
    p_reused = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="logs",
        artifact_type="evtx_process",
        source_filename="sec.evtx",
        source_hash=ev.sha256,
        source_locator="rec:2",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0 + timedelta(minutes=2),
        summary="payload.exe PID 4400 reused",
        payload={"pid": 4400, "process_name": r"C:\Temp\payload.exe", "create_time": (t0 + timedelta(minutes=2)).isoformat()},
    )
    child_of_4400 = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="logs",
        artifact_type="evtx_process",
        source_filename="sec.evtx",
        source_hash=ev.sha256,
        source_locator="rec:3",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0 + timedelta(minutes=3),
        summary="cmd.exe PPID 4400",
        payload={"pid": 5510, "ppid": 4400, "process_name": r"C:\Windows\System32\cmd.exe"},
    )

    # Scenario B: Verified ProcessGuid -> MUST establish CAUSAL_DEPENDENCY
    par_guid = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="logs",
        artifact_type="evtx_process",
        source_filename="sysmon.evtx",
        source_hash=ev.sha256,
        source_locator="sysmon:10",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0 + timedelta(minutes=4),
        summary="winword.exe ProcessGuid verified",
        payload={"pid": 8801, "process_guid": "{GUID-PAR-1}", "process_name": r"C:\Office\winword.exe"},
    )
    chd_guid = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="logs",
        artifact_type="evtx_process",
        source_filename="sysmon.evtx",
        source_hash=ev.sha256,
        source_locator="sysmon:11",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0 + timedelta(minutes=4, seconds=5),
        summary="powershell.exe child with ParentProcessGuid",
        payload={
            "pid": 8802,
            "ppid": 8801,
            "process_guid": "{GUID-CHD-2}",
            "parent_process_guid": "{GUID-PAR-1}",
            "process_name": r"C:\Windows\System32\powershell.exe",
        },
    )
    # Scenario C: Persistence key matching basename ONLY (no full path/hash) -> CORRELATIONAL_ASSOCIATION (causation=False)
    reg_pers = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="registry",
        artifact_type="registry_run_key",
        source_filename="NTUSER.DAT",
        source_hash=ev.sha256,
        source_locator="Run\\Updater",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0 + timedelta(minutes=5),
        summary="Run key points to svchost.exe basename",
        payload={"value": "svchost.exe"},
    )

    db.add_all([p_orig, p_reused, child_of_4400, par_guid, chd_guid, reg_pers])
    db.flush()

    _, links = compute_case_correlations(db, case=case, actor=lead)
    lineage_4400 = [l for l in links if l.link_type == "PROCESS_LINEAGE" and 4400 == l.metadata_json.get("pid")]
    assert len(lineage_4400) >= 1
    assert all(l.causation_established is False and l.epistemic_label == EPISTEMIC_COINCIDENTAL for l in lineage_4400)

    lineage_guid = [l for l in links if l.link_type == "PROCESS_LINEAGE" and l.metadata_json.get("process_guid") == "{guid-par-1}"]
    assert len(lineage_guid) == 1
    assert lineage_guid[0].epistemic_label == EPISTEMIC_CAUSAL
    assert lineage_guid[0].causation_established is True

    pers_links = [l for l in links if l.link_type == "PERSISTENCE_TO_BINARY"]
    assert len(pers_links) >= 1
    assert all(l.causation_established is False and l.epistemic_label == EPISTEMIC_CORRELATIONAL for l in pers_links)
    db.close()


def test_bounded_batching_accounting_unassessed_unknowns_and_exhaustive():
    # Prepare 55 synthetic network artifacts
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=timezone.utc)
    artifacts = [
        {
            "id": f"art-{i:03d}",
            "evidence_id": "ev-1",
            "artifact_domain": "network",
            "artifact_type": "pcap_dns_query",
            "source_filename": "cap.pcap",
            "source_locator": f"pkt:{i}",
            "event_timestamp": (t0 + timedelta(seconds=i)).isoformat(),
            "summary": f"DNS {i}",
            "payload": {"query": f"host{i}.example"},
        }
        for i in range(55)
    ]

    # Mock inference that omits some IDs, duplicates one ID, and hallucinates an unknown ID
    def _mock_infer(spec, prompt, prov, ev_ids, remote_ok):
        import json as _json
        # Find unique art-XXX IDs in batch (IDs appear twice in prompt header + body)
        import re
        ids_in_batch = list(dict.fromkeys(re.findall(r"art-\d{3}", prompt)))
        # Keep only first half of IDs, duplicate the first one, and inject fake ID
        kept = ids_in_batch[: max(1, len(ids_in_batch) // 2)]
        assessments = [{"artifact_id": kept[0], "verdict": "SUSPICIOUS", "confidence": 0.9, "rationale": "ok"}]
        for aid in kept:
            assessments.append({"artifact_id": aid, "verdict": "OBSERVED", "confidence": 0.8, "rationale": "seen"})
        assessments.append({"artifact_id": "hallucinated-art-999", "verdict": "MALICIOUS", "confidence": 0.99, "rationale": "fake"})
        return {
            "status": "COMPLETED",
            "execution_id": str(uuid.uuid4()),
            "model_name": "mock-qwen",
            "structured_json": {
                "findings": [],
                "artifact_assessments": assessments,
                "entities": [],
            },
        }

    # Bounded run: batch_size=20, max_batches=2 -> 40 analyzed, 15 SKIPPED_BUDGET_CAP
    res_bounded = run_parallel_domain_agents(
        case_id="c1",
        scenario_type="phishing",
        provider="local_gpu",
        artifacts=artifacts,
        evidence_remote_flags={"ev-1": True},
        infer_fn=_mock_infer,
        batch_size=20,
        max_batches=2,
        exhaustive_batches=False,
    )
    net = res_bounded["network_agent"]
    acct = net["batch_manifest"]["observation_accounting"]
    assert acct["total_artifacts"] == 55
    assert acct["analyzed_count"] == 40
    assert acct["skipped_count"] == 15
    assert acct["unassessed_by_model_count"] > 0
    assert "hallucinated-art-999" in acct["quarantined_unknown_ids"]
    assert "duplicate_artifact_ids" in acct and len(acct["duplicate_artifact_ids"]) >= 1

    # Ensure unassessed IDs are NEVER labeled BENIGN
    assessments_map = net["structured_output"]["artifact_assessments"]
    assert any(v["verdict"] == "UNASSESSED_BY_MODEL" for v in assessments_map.values())
    assert not any(v["verdict"] == "BENIGN" for v in assessments_map.values())
    assert assessments_map["art-054"]["verdict"] == "SKIPPED_BUDGET_CAP"
    assert len(net["batch_manifest"]["prompt_audit"]) == 2
    assert all(len(pa["prompt_sha256"]) == 64 for pa in net["batch_manifest"]["prompt_audit"])

    # Exhaustive run: all 55 analyzed across 3 batches, 0 skipped
    res_exh = run_parallel_domain_agents(
        case_id="c1",
        scenario_type="phishing",
        provider="local_gpu",
        artifacts=artifacts,
        evidence_remote_flags={"ev-1": True},
        infer_fn=_mock_infer,
        batch_size=20,
        max_batches=2,
        exhaustive_batches=True,
    )
    acct_exh = res_exh["network_agent"]["batch_manifest"]["observation_accounting"]
    assert acct_exh["analyzed_count"] == 55
    assert acct_exh["skipped_count"] == 0


def test_pre_sis_barrier_stale_conflict_and_force_partial_gate(tmp_path: Path):
    db, org, lead, case, ev, job = _setup_db(tmp_path)
    t0 = datetime(2026, 5, 1, 11, 0, 0, tzinfo=timezone.utc)
    art = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        evidence_id=ev.id,
        job_id=job.id,
        artifact_domain="logs",
        artifact_type="evtx_process",
        source_filename="sec.evtx",
        source_hash=ev.sha256,
        source_locator="rec:1",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0,
        summary="Sample EVTX record",
        payload={"process_name": "powershell.exe"},
    )
    db.add(art)
    db.flush()

    # Simulate an execution where network/logs had skipped artifacts (BARRIER_INCOMPLETE)
    ev_ver_hash = compute_case_evidence_version_hash(db, case_id=case.id)
    run_id = str(uuid.uuid4())
    partial_exec = AgentExecution(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        job_id=job.id,
        agent_name="host_agent",
        version=1,
        status=ExecutionState.COMPLETED,
        provider="local_gpu",
        execution_id=str(uuid.uuid4()),
        investigation_run_id=run_id,
        evidence_version_hash=ev_ver_hash,
        batch_manifest={
            "batches_executed": 1,
            "observation_accounting": {"total_artifacts": 30, "analyzed_count": 20, "skipped_count": 10},
        },
        input_references=[art.id],
        output_references=[ev.id],
        structured_output={
            "deterministic_findings": [
                {
                    "finding_id": "find-partial-1",
                    "title": "PowerShell Process Execution",
                    "statement": "Observed execution of powershell.exe in security event log.",
                    "supporting_artifact_ids": [art.id],
                    "supporting_evidence_ids": [ev.id],
                    "source_locator": "rec:1",
                    "source_filename": "sec.evtx",
                    "confidence": 1.0,
                }
            ],
            "entities": [],
        },
    )
    db.add(partial_exec)
    db.flush()

    sis_partial = build_new_sis_version(db, case=case, actor=lead, change_summary="Partial batch test")
    assert sis_partial.state_payload["barrier_status"] == "BARRIER_INCOMPLETE"

    # Approval MUST block unless force_partial=True
    with pytest.raises(HTTPException) as exc_partial:
        approve_sis_version(db, sis=sis_partial, actor=lead, force_partial=False)
    assert exc_partial.value.status_code == 409

    approved = approve_sis_version(db, sis=sis_partial, actor=lead, force_partial=True)
    assert approved.status.value == "APPROVED"

    # Adding new evidence / marking prior executions STALE blocks new SIS build (409 STALE_EVIDENCE)
    mark_prior_executions_stale(db, case_id=case.id)
    with pytest.raises(HTTPException) as exc_stale:
        build_new_sis_version(db, case=case, actor=lead)
    assert exc_stale.value.status_code == 409
    assert "STALE_EVIDENCE" in str(exc_stale.value.detail)

    # Mismatched investigation_run_id across same version triggers 409 EXECUTION_ID_CONFLICT
    fresh_exec = AgentExecution(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        job_id=job.id,
        agent_name="host_agent",
        version=2,
        status=ExecutionState.COMPLETED,
        execution_id=str(uuid.uuid4()),
        investigation_run_id="run-A",
        evidence_version_hash=ev_ver_hash,
    )
    conflict_exec = AgentExecution(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case.id,
        job_id=job.id,
        agent_name="network_agent",
        version=2,
        status=ExecutionState.NOT_IN_SCOPE,
        execution_id=str(uuid.uuid4()),
        investigation_run_id="run-B",
        evidence_version_hash=ev_ver_hash,
    )
    db.add_all([fresh_exec, conflict_exec])
    db.flush()
    with pytest.raises(HTTPException) as exc_conf:
        validate_pre_sis_barrier(db, case=case, agent_runs=[fresh_exec, conflict_exec])
    assert exc_conf.value.status_code == 409
    assert "EXECUTION_ID_CONFLICT" in str(exc_conf.value.detail)
    db.close()

