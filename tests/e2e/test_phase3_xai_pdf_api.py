import os
from pathlib import Path
import uuid

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
from app.core.rbac import Role
from app.core.security import hash_password
from app.db.base import Base
from app.db.session import build_engine, get_db
from app.main import create_app
from app.models.entities import EvidenceItem, Organization, User


def _setup_p3_app(tmp_path: Path):
    db_path = tmp_path / "phase3_e2e.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["EVIDENCE_STORAGE_ROOT"] = str(tmp_path / "evidence")
    os.environ["CASE_WORKSPACE_ROOT"] = str(tmp_path / "workspaces")
    os.environ["REPORTS_STORAGE_ROOT"] = str(tmp_path / "reports")
    os.environ["AUDIT_LEDGER_PATH"] = str(tmp_path / "audit_ledger.jsonl")
    os.environ["VAULT_ENCRYPTION_ENABLED"] = "false"
    get_settings.cache_clear()

    engine = build_engine(os.environ["DATABASE_URL"])
    Base.metadata.create_all(bind=engine)
    SessionCls = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = create_app()

    def override_db():
        db = SessionCls()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    return TestClient(app), SessionCls


def test_byte_xai_inspector_two_pass_pdf_manifest_cypher_and_governance(tmp_path: Path):
    client, SessionCls = _setup_p3_app(tmp_path)

    with SessionCls() as db:
        org = Organization(id=str(uuid.uuid4()), name="Phase3 Org", slug="phase3-org")
        db.add(org)
        db.flush()
        admin = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="admin@p3.local",
            full_name="P3 Admin",
            password_hash=hash_password("Pass123!"),
            role=Role.ORG_ADMIN,
        )
        lead = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="lead@p3.local",
            full_name="P3 Lead",
            password_hash=hash_password("Pass123!"),
            role=Role.LEAD_INVESTIGATOR,
        )
        db.add_all([admin, lead])
        db.commit()
        org_id = org.id

    admin_hdr = {"Authorization": f"Bearer {client.post('/api/v1/auth/login', json={'email': 'admin@p3.local', 'password': 'Pass123!'}).json()['access_token']}"}
    lead_hdr = {"Authorization": f"Bearer {client.post('/api/v1/auth/login', json={'email': 'lead@p3.local', 'password': 'Pass123!'}).json()['access_token']}"}

    # Governance PATCH organization policy
    p_org = client.patch(f"/api/v1/auth/organizations/{org_id}", headers=admin_hdr, json={"mfa_required": True})
    assert p_org.status_code == 200 and p_org.json()["mfa_required"] is True

    # Create phishing case & upload phishing email + HTTP stream from sample dataset
    c_res = client.post(
        "/api/v1/cases",
        headers=lead_hdr,
        json={"case_number": "CASE-P3-001", "title": "Phase 3 XAI & PDF", "scenario_type": "phishing"},
    )
    assert c_res.status_code == 201
    case_id = c_res.json()["id"]

    root = Path(__file__).resolve().parents[2]
    ev_dir = root / "datasets" / "phishing_sample" / "evidence"
    for fp in sorted(ev_dir.iterdir()):
        if not fp.is_file():
            continue
        up = client.post(
            f"/api/v1/cases/{case_id}/evidence/upload",
            headers=lead_hdr,
            files={"file": (fp.name, fp.read_bytes(), "application/octet-stream")},
        )
        assert up.status_code == 201
        ev_id = up.json()["id"]
        assert client.post(
            f"/api/v1/cases/{case_id}/evidence/{ev_id}/authorize",
            headers=lead_hdr,
            json={"examination_authorized": True, "remote_transfer_authorized": False, "notes": "P3 auth"},
        ).status_code == 200

    # Run full pipeline
    pipe = client.post(
        f"/api/v1/cases/{case_id}/pipeline/run",
        headers=lead_hdr,
        json={"provider": "local_gpu", "run_agents": True, "run_correlation": True, "run_graph": True, "run_rag": True, "update_sis": True},
    )
    assert pipe.status_code == 200, pipe.text

    # Test Byte-Level XAI Inspector (working copy only, bounded <= 1024B)
    arts = client.get(f"/api/v1/cases/{case_id}/artifacts", headers=lead_hdr).json()
    assert len(arts) >= 1
    art_id = arts[0]["id"]

    bx = client.get(f"/api/v1/cases/{case_id}/artifacts/{art_id}/inspect-bytes?offset=0&length=128", headers=lead_hdr)
    assert bx.status_code == 200, bx.text
    bx_data = bx.json()
    assert bx_data["inspected_length"] > 0 and bx_data["inspected_length"] <= 128
    assert "shannon_entropy" in bx_data and "hex_dump" in bx_data
    assert bx_data["source"] == "ISOLATED_VERIFIED_WORKING_COPY"

    # Length > 1024 must reject 422
    assert client.get(f"/api/v1/cases/{case_id}/artifacts/{art_id}/inspect-bytes?length=2048", headers=lead_hdr).status_code == 422

    # Path traversal outside workspace blocked with 403
    with SessionCls() as db:
        ev = db.get(EvidenceItem, arts[0]["evidence_id"])
        assert ev is not None
        saved_wc = ev.working_copy_path
        ev.working_copy_path = str(root / "README.md")
        db.commit()
    assert client.get(f"/api/v1/cases/{case_id}/artifacts/{art_id}/inspect-bytes?length=64", headers=lead_hdr).status_code == 403
    with SessionCls() as db:
        ev = db.get(EvidenceItem, arts[0]["evidence_id"])
        assert ev is not None
        ev.working_copy_path = saved_wc
        db.commit()

    # Check byte inspection audit log event exists
    aud = client.get(f"/api/v1/audit/cases/{case_id}", headers=lead_hdr).json()
    assert any(row["action"] == "artifact.byte_inspect" for row in aud)

    # Test Dedicated XAI Workstation Dossier endpoint
    dossier_res = client.get(f"/api/v1/cases/{case_id}/xai/dossier", headers=lead_hdr)
    assert dossier_res.status_code == 200, dossier_res.text
    dossier = dossier_res.json()
    assert set(dossier["epistemic_taxonomy"].keys()) == {
        "CAUSAL_DEPENDENCY",
        "CORRELATIONAL_ASSOCIATION",
        "COINCIDENTAL_NOISE",
        "AMBIGUOUS_UNKNOWN",
    }
    assert set(dossier["evidence_tier_breakdown"].keys()) >= {
        "observed_facts",
        "correlated_evidence",
        "agent_inferences",
        "hypotheses",
        "unresolved_conclusions",
    }
    assert dossier["evidence_tier_breakdown"]["observed_facts"] >= 1
    assert len(dossier["findings"]) >= 1
    assert all("why_causal_or_blocked" in c and "counterfactual" in c for c in dossier["correlations"])

    # Test Dual-Mode Conversational Chatbot endpoint ("Explain about this case" + RAG entity query)
    chat_overview = client.post(
        f"/api/v1/cases/{case_id}/assistant/query",
        headers=lead_hdr,
        json={
            "question": "Explain about this case",
            "conversation_history": [{"role": "user", "content": "Hello"}],
            "allow_llm": False,
        },
    )
    assert chat_overview.status_code == 200, chat_overview.text
    chat_data = chat_overview.json()
    assert chat_data["mode"] == "deterministic"
    assert chat_data["sis_version"] == 1
    assert "CASE-P3-001" in chat_data["answer"]
    assert len(chat_data["recommended_xai_targets"]) >= 1

    chat_rag = client.post(
        f"/api/v1/cases/{case_id}/assistant/query",
        headers=lead_hdr,
        json={"question": "Which phishing domain was accessed via DNS or HTTP?"},
    )
    assert chat_rag.status_code == 200, chat_rag.text
    assert "micros0ft-verify.example" in chat_rag.json()["answer"]

    # Test Graph Cypher export includes epistemic labels & is audited
    cyp = client.get(f"/api/v1/cases/{case_id}/graph/cypher", headers=lead_hdr)
    assert cyp.status_code == 200
    assert "MERGE (" in cyp.json()["cypher"]
    assert "epistemic_label" in cyp.json()["cypher"]

    # Test Two-Pass ReportLab PDF, external report_manifest.json & post-render PDF hash verification
    rep = client.post(f"/api/v1/cases/{case_id}/reports/generate", headers=lead_hdr, json={"include_pdf": True})
    assert rep.status_code == 201, rep.text
    rep_data = rep.json()
    assert len(rep_data["json_hash"]) == 64
    assert len(rep_data["pdf_hash"]) == 64
    assert Path(rep_data["manifest_path"]).exists()

    ver_ok = client.get(f"/api/v1/cases/{case_id}/reports/{rep_data['id']}/verify", headers=lead_hdr)
    assert ver_ok.status_code == 200
    assert ver_ok.json()["intact"] is True
    assert ver_ok.json()["pdf_intact"] is True
    assert ver_ok.json()["manifest_intact"] is True

    # Tamper 1 byte of persisted PDF on disk -> verify catches PDF tampering independently of JSON!
    pdf_bytes = bytearray(Path(rep_data["pdf_path"]).read_bytes())
    pdf_bytes[-1] ^= 0x42
    Path(rep_data["pdf_path"]).write_bytes(bytes(pdf_bytes))

    ver_bad = client.get(f"/api/v1/cases/{case_id}/reports/{rep_data['id']}/verify", headers=lead_hdr)
    assert ver_bad.status_code == 200
    assert ver_bad.json()["intact"] is False
    assert ver_bad.json()["pdf_intact"] is False
    assert ver_bad.json()["json_intact"] is True

