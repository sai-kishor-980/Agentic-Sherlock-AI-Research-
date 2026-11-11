import hashlib
import json
from pathlib import Path
import uuid

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.rbac import Role
from app.core.security import hash_password
from app.db.base import Base
from app.db.session import SessionLocal, engine
from app.main import create_app
from app.models.entities import Organization, User


ROOT = Path(__file__).resolve().parents[2]


def _setup_test_users(tmp_path: Path):
    settings = get_settings()
    settings.evidence_storage_root = tmp_path / "vault" / "evidence"
    settings.reports_storage_root = tmp_path / "vault" / "reports"
    settings.chroma_persist_dir = tmp_path / "vault" / "chroma"

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        org = Organization(id=str(uuid.uuid4()), name="E2E Phish Lab", slug="e2e-phish-lab")
        db.add(org)
        db.flush()

        inv = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="inv@e2e.local",
            full_name="Inv E2E",
            role=Role.INVESTIGATOR,
            password_hash=hash_password("InvPass123!"),
        )
        lead = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="lead@e2e.local",
            full_name="Lead E2E",
            role=Role.LEAD_INVESTIGATOR,
            password_hash=hash_password("LeadPass123!"),
        )
        db.add_all([inv, lead])
        db.commit()
    finally:
        db.close()


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_phishing_17_step_e2e_via_fastapi_api(tmp_path: Path):
    """
    First Major Milestone: Full 17-step Phishing Reconstruction via FastAPI HTTP API:
    Case creation -> Evidence upload -> SHA-256 verification -> Original preservation check ->
    Authorization -> prot1-main extraction -> Normalized artifacts -> 5 Agents + Supervisor ->
    Deterministic correlation -> Graph -> ChromaDB RAG -> Assistant Q&A ->
    Versioned SIS + XAI -> Investigator Challenge -> Role-gated Approval -> ReportLab PDF + JSON.
    """
    _setup_test_users(tmp_path)
    app = create_app()
    client = TestClient(app)

    inv_hdrs = _login(client, "inv@e2e.local", "InvPass123!")
    lead_hdrs = _login(client, "lead@e2e.local", "LeadPass123!")

    # Step 1: Create Phishing case
    rc = client.post(
        "/api/v1/cases",
        headers=lead_hdrs,
        json={
            "case_number": "CASE-E2E-PHISH-001",
            "title": "Executive OAuth Phishing Incident",
            "description": "End-to-end H-MACFR phishing validation",
            "scenario_type": "phishing",
            "selected_inference_provider": "local_gpu",
        },
    )
    assert rc.status_code == 201, rc.text
    case_id = rc.json()["id"]

    # Step 2-5: Upload phishing dataset evidence files, verify SHA-256 & authorize examination
    ev_dir = ROOT / "datasets" / "phishing_sample" / "evidence"
    assert ev_dir.exists()
    original_hashes = {}
    for fpath in sorted(ev_dir.iterdir()):
        if not fpath.is_file():
            continue
        raw = fpath.read_bytes()
        expected_sha = hashlib.sha256(raw).hexdigest()
        ru = client.post(
            f"/api/v1/cases/{case_id}/evidence/upload",
            headers=inv_hdrs,
            files={"file": (fpath.name, raw, "application/octet-stream")},
        )
        assert ru.status_code == 201, ru.text
        ev = ru.json()
        assert ev["sha256"] == expected_sha
        original_hashes[fpath.name] = expected_sha

        rv = client.post(f"/api/v1/cases/{case_id}/evidence/{ev['id']}/verify", headers=inv_hdrs)
        assert rv.status_code == 200 and rv.json()["original_intact"] is True

        ra = client.post(
            f"/api/v1/cases/{case_id}/evidence/{ev['id']}/authorize",
            headers=lead_hdrs,
            json={"examination_authorized": True, "remote_transfer_authorized": False, "notes": "Authorized E2E"},
        )
        assert ra.status_code == 200 and ra.json()["examination_authorized"] is True

    # Step 6-12: Execute orchestrated H-MACFR reconstruction pipeline
    rp = client.post(
        f"/api/v1/cases/{case_id}/pipeline/run",
        headers=lead_hdrs,
        json={
            "provider": "local_gpu",
            "run_agents": True,
            "run_correlation": True,
            "run_graph": True,
            "run_rag": True,
            "update_sis": True,
        },
    )
    assert rp.status_code == 200, rp.text
    pipe = rp.json()
    assert pipe["extraction_job"]["status"] == "COMPLETED"
    assert pipe["correlation_count"] >= 1
    assert pipe["sis_version_number"] == 1
    assert pipe["graph_summary"]["node_count"] >= 5

    # Verify normalized artifacts and correlation causation distinction
    arts = client.get(f"/api/v1/cases/{case_id}/artifacts", headers=inv_hdrs).json()
    assert len(arts) >= 5
    corrs = client.get(f"/api/v1/cases/{case_id}/correlations", headers=inv_hdrs).json()
    assert any(c["link_type"] == "EMAIL_URL_TO_NETWORK" and c["causation_established"] is True for c in corrs)
    assert all(not c["causation_established"] for c in corrs if c["link_type"] == "TEMPORAL_PROXIMITY")

    # Verify RAG-grounded Assistant Q&A cites evidence IDs
    qa = client.post(
        f"/api/v1/cases/{case_id}/assistant/query",
        headers=inv_hdrs,
        json={"question": "Which phishing domain was accessed via DNS or HTTP after the email?"},
    )
    assert qa.status_code == 200, qa.text
    assert "micros0ft-verify.example" in qa.json()["answer"]
    assert len(qa.json()["grounded_evidence_ids"]) >= 1

    # Verify SIS + XAI + Challenge blocking + Lead Approval
    sis_list = client.get(f"/api/v1/cases/{case_id}/sis", headers=inv_hdrs).json()
    sis_v1 = sis_list[0]
    assert len(sis_v1["xai_trace"]["claims"]) >= 1

    # Draft report discloses UNREVIEWED DRAFT
    rep_draft = client.post(
        f"/api/v1/cases/{case_id}/reports/generate",
        headers=inv_hdrs,
        json={"sis_version_id": sis_v1["id"], "include_pdf": True},
    )
    assert rep_draft.status_code == 201
    assert rep_draft.json()["is_approved_snapshot"] is False
    assert "UNREVIEWED DRAFT" in rep_draft.json()["unreviewed_disclosure"]

    # Raise challenge -> blocks approval until resolved
    ch = client.post(
        f"/api/v1/cases/{case_id}/challenges",
        headers=inv_hdrs,
        json={
            "sis_version_id": sis_v1["id"],
            "target_claim_id": sis_v1["xai_trace"]["claims"][0]["claim_id"],
            "challenge_reason": "Verify relay IP ownership and timezone before approval.",
            "alternative_hypothesis": "Forwarded benign security test",
        },
    )
    assert ch.status_code == 201
    ch_id = ch.json()["id"]

    # Approval blocked by open challenge & investigator role check
    assert client.post(f"/api/v1/cases/{case_id}/sis/approve", headers=inv_hdrs, json={"sis_version_id": sis_v1["id"]}).status_code == 403
    assert client.post(f"/api/v1/cases/{case_id}/sis/approve", headers=lead_hdrs, json={"sis_version_id": sis_v1["id"]}).status_code == 409

    # Resolve challenge -> Lead Investigator approves -> Immutable PDF + JSON report downloaded
    res_ch = client.post(
        f"/api/v1/cases/{case_id}/challenges/{ch_id}/resolve",
        headers=lead_hdrs,
        json={"status": "RESOLVED", "resolution_notes": "SPF fail and external relay 203.0.113.77 verified."},
    )
    assert res_ch.status_code == 200
    app_res = client.post(f"/api/v1/cases/{case_id}/sis/approve", headers=lead_hdrs, json={"sis_version_id": sis_v1["id"]})
    assert app_res.status_code == 200 and app_res.json()["status"] == "APPROVED"

    rep_app = client.post(
        f"/api/v1/cases/{case_id}/reports/generate",
        headers=lead_hdrs,
        json={"sis_version_id": sis_v1["id"], "include_pdf": True},
    )
    assert rep_app.status_code == 201
    assert rep_app.json()["is_approved_snapshot"] is True
    pdf_dl = client.get(f"/api/v1/cases/{case_id}/reports/{rep_app.json()['id']}/download?fmt=pdf", headers=lead_hdrs)
    assert pdf_dl.status_code == 200 and pdf_dl.content.startswith(b"%PDF")
    json_dl = client.get(f"/api/v1/cases/{case_id}/reports/{rep_app.json()['id']}/download?fmt=json", headers=lead_hdrs)
    assert json_dl.status_code == 200

    # Confirm source dataset files untouched
    for fname, sha in original_hashes.items():
        assert hashlib.sha256((ev_dir / fname).read_bytes()).hexdigest() == sha


def test_all_three_scenarios_ground_truth_metrics(tmp_path: Path):
    from scripts.evaluate_scenarios import evaluate_all_scenarios

    summary = evaluate_all_scenarios(tmp_path)
    for key in ("phishing_sample", "ransomware_sample", "unauthorized_access_sample"):
        m = summary[key]
        assert m["extraction_status"] == "COMPLETED"
        assert m["indicator_recall"] >= 0.99
        assert m["out_of_scope_honesty_passed"] is True
        assert m["unsupported_conclusion_rate"] == 0.0
        assert m["approved_report_pdf_exists"] is True

