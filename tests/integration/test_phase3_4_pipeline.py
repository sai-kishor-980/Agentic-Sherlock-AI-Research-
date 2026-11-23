from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import threading
import uuid

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.rbac import Role
from app.core.security import hash_password
from app.db.session import SessionLocal, engine
from app.db.base import Base
from app.main import create_app
from app.models.entities import (
    Case,
    CorrelationLink,
    EvidenceItem,
    ExecutionState,
    InvestigationJob,
    NormalizedArtifactRecord,
    Organization,
    ScenarioType,
    User,
)
from app.services.agent_orchestrator import run_supervisor_and_agents
from app.services.correlation_service import compute_case_correlations
from app.services.inference_gateway import InferenceGateway
from app.services.rag_service import index_case_into_rag, query_case_rag
from app.services.report_service import generate_immutable_report
from app.services.sis_service import (
    approve_sis_version,
    build_new_sis_version,
    create_challenge,
    resolve_challenge,
)
from app.models.entities import ChallengeStatus


def _reset_and_seed(tmp_path: Path):
    settings = get_settings()
    settings.evidence_storage_root = tmp_path / "evidence"
    settings.reports_storage_root = tmp_path / "reports"
    settings.chroma_persist_dir = tmp_path / "chroma"
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()
    org = Organization(id=str(uuid.uuid4()), name="Test Forensics Lab", slug="test-lab")
    inv = User(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        email="inv@lab.local",
        full_name="Investigator One",
        role=Role.INVESTIGATOR,
        password_hash=hash_password("Secret123!"),
    )
    lead = User(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        email="lead@lab.local",
        full_name="Lead One",
        role=Role.LEAD_INVESTIGATOR,
        password_hash=hash_password("Secret123!"),
    )
    case_a = Case(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_number="CASE-PHISH-100",
        title="Phishing Intrusion",
        scenario_type=ScenarioType.PHISHING,
        created_by_id=lead.id,
    )
    case_b = Case(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_number="CASE-OTHER-200",
        title="Separate Tenant/Case Secret",
        scenario_type=ScenarioType.RANSOMWARE,
        created_by_id=lead.id,
    )
    db.add(org)
    db.flush()
    db.add_all([inv, lead])
    db.flush()
    db.add_all([case_a, case_b])
    db.flush()
    return db, org, inv, lead, case_a, case_b


def test_inference_gateway_honest_failure_remote_block_and_http_protocol(tmp_path: Path):
    gw = InferenceGateway()

    # 1. Local GPU on CPU-only box must fail honestly (no fake outputs)
    res_local = gw.invoke(
        provider_name="local_gpu",
        agent_name="network_agent",
        adapter_name="network",
        system_prompt="sys",
        user_prompt="usr",
        evidence_ids=["ev1"],
        remote_transfer_authorized=False,
    )
    assert res_local.status == "FAILED"
    assert res_local.structured_json is None
    assert "CUDA" in (res_local.failure_details or "") or "missing" in (res_local.failure_details or "")

    # 2. Remote provider with remote_transfer_authorized=False must BLOCK
    res_blocked = gw.invoke(
        provider_name="colab_gpu",
        agent_name="network_agent",
        adapter_name="network",
        system_prompt="sys",
        user_prompt="usr",
        evidence_ids=["ev1"],
        remote_transfer_authorized=False,
    )
    assert res_blocked.status == "BLOCKED"

    # 3. Verify Colab HTTP protocol end-to-end against an ephemeral HTTP server
    received_headers = {}

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received_headers["auth"] = self.headers.get("Authorization")
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps(
                {
                    "model_name": "unsloth/Qwen2.5-7B-Instruct-bnb-4bit",
                    "runtime_version": "test-gpu-http",
                    "quantization": "bnb-4bit",
                    "raw_text": '```json\n{"findings":[{"title":"Suspicious DNS","statement":"Resolved lookalike domain","confidence":0.85,"supporting_evidence_ids":["ev1"]}],"unknowns":[]}\n```',
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        settings = get_settings()
        old_url, old_key = settings.inference_colab_url, settings.inference_colab_api_key
        settings.inference_colab_url = f"http://127.0.0.1:{port}"
        settings.inference_colab_api_key = "test-bearer-xyz"
        res_ok = InferenceGateway().invoke(
            provider_name="colab_gpu",
            agent_name="network_agent",
            adapter_name="network",
            system_prompt="sys",
            user_prompt="usr",
            evidence_ids=["ev1"],
            remote_transfer_authorized=True,
        )
        assert res_ok.status == "COMPLETED"
        assert received_headers["auth"] == "Bearer test-bearer-xyz"
        assert res_ok.structured_json["findings"][0]["title"] == "Suspicious DNS"
    finally:
        settings.inference_colab_url, settings.inference_colab_api_key = old_url, old_key
        srv.shutdown()
        srv.server_close()


def test_correlation_temporal_vs_causal_rag_isolation_sis_and_report(tmp_path: Path):
    db, org, inv, lead, case_a, case_b = _reset_and_seed(tmp_path)
    t0 = datetime(2026, 11, 10, 9, 15, 0, tzinfo=timezone.utc)

    ev_eml = EvidenceItem(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_a.id,
        evidence_uid="EVD-001",
        filename="phish.eml",
        detected_type="email",
        sha256=hashlib.sha256(b"eml").hexdigest(),
        file_size_bytes=3,
        original_storage_path=str(tmp_path / "p.eml"),
        working_copy_path=str(tmp_path / "p_wc.eml"),
        integrity_verified=True,
        examination_authorized=True,
        remote_transfer_authorized=False,
        registered_by_id=lead.id,
    )
    ev_pcap = EvidenceItem(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_a.id,
        evidence_uid="EVD-002",
        filename="cap.pcap",
        detected_type="pcap",
        sha256=hashlib.sha256(b"pcap").hexdigest(),
        file_size_bytes=4,
        original_storage_path=str(tmp_path / "c.pcap"),
        working_copy_path=str(tmp_path / "c_wc.pcap"),
        integrity_verified=True,
        examination_authorized=True,
        remote_transfer_authorized=False,
        registered_by_id=lead.id,
    )
    ev_log = EvidenceItem(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_a.id,
        evidence_uid="EVD-003",
        filename="sec.evtx",
        detected_type="eventlog",
        sha256=hashlib.sha256(b"evtx").hexdigest(),
        file_size_bytes=4,
        original_storage_path=str(tmp_path / "s.evtx"),
        working_copy_path=str(tmp_path / "s_wc.evtx"),
        integrity_verified=True,
        examination_authorized=True,
        remote_transfer_authorized=False,
        registered_by_id=lead.id,
    )
    ev_other = EvidenceItem(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_b.id,
        evidence_uid="EVD-999",
        filename="ransom.evtx",
        detected_type="eventlog",
        sha256=hashlib.sha256(b"other").hexdigest(),
        file_size_bytes=5,
        original_storage_path=str(tmp_path / "o.evtx"),
        working_copy_path=str(tmp_path / "o_wc.evtx"),
        integrity_verified=True,
        examination_authorized=True,
        remote_transfer_authorized=False,
        registered_by_id=lead.id,
    )
    db.add_all([ev_eml, ev_pcap, ev_log, ev_other])
    db.flush()

    job1 = InvestigationJob(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_a.id,
        job_type="EXTRACTION",
        status=ExecutionState.COMPLETED,
        version=1,
        created_by_id=lead.id,
    )
    job2 = InvestigationJob(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_b.id,
        job_type="EXTRACTION",
        status=ExecutionState.COMPLETED,
        version=1,
        created_by_id=lead.id,
    )
    db.add_all([job1, job2])
    db.flush()

    art_eml = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_a.id,
        evidence_id=ev_eml.id,
        job_id=job1.id,
        artifact_domain="email",
        artifact_type="email_message",
        source_filename="phish.eml",
        source_hash=ev_eml.sha256,
        source_locator="eml:1",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0,
        summary="Phish URL https://evil-login.example/auth",
        payload={
            "from": "attacker@evil-login.example",
            "to": "alice@corp.local",
            "subject": "Reset",
            "urls": ["https://evil-login.example/auth"],
            "authentication_results": "spf=fail",
        },
    )
    art_dns = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_a.id,
        evidence_id=ev_pcap.id,
        job_id=job1.id,
        artifact_domain="network",
        artifact_type="pcap_dns_query",
        source_filename="cap.pcap",
        source_hash=ev_pcap.sha256,
        source_locator="pcap:dns[0]",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0 + timedelta(seconds=12),
        summary="DNS query evil-login.example",
        payload={"query": "evil-login.example", "src_ip": "10.0.0.5"},
    )
    art_http = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_a.id,
        evidence_id=ev_pcap.id,
        job_id=job1.id,
        artifact_domain="network",
        artifact_type="pcap_http_request",
        source_filename="cap.pcap",
        source_hash=ev_pcap.sha256,
        source_locator="pcap:http[0]",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0 + timedelta(seconds=14),
        summary="HTTP GET https://evil-login.example/auth",
        payload={"host": "evil-login.example", "full_url": "https://evil-login.example/auth", "src_ip": "10.0.0.5"},
    )
    art_log_unrelated = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_a.id,
        evidence_id=ev_log.id,
        job_id=job1.id,
        artifact_domain="logs",
        artifact_type="evtx_logon",
        source_filename="sec.evtx",
        source_hash=ev_log.sha256,
        source_locator="evtx:1",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0 + timedelta(seconds=30),
        summary="Unrelated service logon by SYSTEM",
        payload={"target_username": "SYSTEM", "event_id": 4624},
    )
    art_other_case = NormalizedArtifactRecord(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        case_id=case_b.id,
        evidence_id=ev_other.id,
        job_id=job2.id,
        artifact_domain="logs",
        artifact_type="evtx_process_creation",
        source_filename="ransom.evtx",
        source_hash=ev_other.sha256,
        source_locator="evtx:9",
        extraction_tool="test",
        extractor_version="1.0",
        extraction_timestamp=t0,
        extraction_status="COMPLETED",
        event_timestamp=t0,
        summary="SECRET_CASE_B_RANSOMWARE_INDICATOR evil-login.example",
        payload={"process_name": "lockbit.exe"},
    )
    db.add_all([art_eml, art_dns, art_http, art_log_unrelated, art_other_case])
    db.flush()

    # Agents + Supervisor (memory & registry have zero evidence -> MUST be NOT_IN_SCOPE)
    _job, execs = run_supervisor_and_agents(db, case=case_a, actor=lead, provider="local_gpu")
    by_name = {e.agent_name: e for e in execs}
    assert by_name["memory_agent"].status == ExecutionState.NOT_IN_SCOPE
    assert by_name["registry_agent"].status == ExecutionState.NOT_IN_SCOPE
    # CPU-only host -> in-scope model inference fails honestly rather than faking
    assert by_name["network_agent"].status == ExecutionState.FAILED

    # Correlation: exact HTTP URL match = CAUSAL (True); DNS domain-only = CORRELATIONAL (False); TEMPORAL_PROXIMITY = False
    _, links = compute_case_correlations(db, case=case_a, actor=lead)
    email_links = [l for l in links if l.link_type == "EMAIL_URL_TO_NETWORK"]
    assert any(l.causation_established is True and l.epistemic_label == "CAUSAL_DEPENDENCY" for l in email_links)
    assert any(l.causation_established is False and l.epistemic_label == "CORRELATIONAL_ASSOCIATION" for l in email_links)
    by_type = {l.link_type: l for l in links}
    assert "TEMPORAL_PROXIMITY" in by_type
    assert by_type["TEMPORAL_PROXIMITY"].causation_established is False

    # RAG isolation check
    index_case_into_rag(db, case=case_a)
    index_case_into_rag(db, case=case_b)
    hits_a = query_case_rag(case=case_a, query_text="SECRET_CASE_B_RANSOMWARE_INDICATOR evil-login.example")
    assert all("SECRET_CASE_B_RANSOMWARE_INDICATOR" not in h["text"] for h in hits_a)

    # SIS + Challenge + Role-gated Approval + PDF/JSON export
    sis_v1 = build_new_sis_version(db, case=case_a, actor=lead)
    unreviewed_snap = generate_immutable_report(db, case=case_a, sis=sis_v1, actor=lead)
    assert unreviewed_snap.is_approved_snapshot is False
    assert "UNREVIEWED DRAFT" in unreviewed_snap.unreviewed_disclosure
    assert Path(unreviewed_snap.pdf_path).exists() and Path(unreviewed_snap.pdf_path).stat().st_size > 500

    ch = create_challenge(
        db,
        case=case_a,
        sis=sis_v1,
        actor=inv,
        target_claim_id="tl-1",
        challenge_reason="Verify timezone offset on MX relay.",
        alternative_hypothesis="Relay clock skewed by +5m",
    )
    # Cannot approve while challenge is OPEN or as regular INVESTIGATOR
    import pytest
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_role:
        approve_sis_version(db, sis=sis_v1, actor=inv)
    assert exc_role.value.status_code == 403

    with pytest.raises(HTTPException) as exc_open:
        approve_sis_version(db, sis=sis_v1, actor=lead)
    assert exc_open.value.status_code == 409

    resolve_challenge(db, challenge=ch, actor=lead, new_status=ChallengeStatus.RESOLVED, resolution_notes="UTC verified.")
    approved = approve_sis_version(db, sis=sis_v1, actor=lead)
    approved_snap = generate_immutable_report(db, case=case_a, sis=approved, actor=lead)
    assert approved_snap.is_approved_snapshot is True
    assert approved_snap.unreviewed_disclosure == ""
    assert Path(approved_snap.json_path).exists()
    db.close()
