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


def _seed_auth_user(tmp_path: Path):
    settings = get_settings()
    settings.evidence_storage_root = tmp_path / "evidence"
    settings.reports_storage_root = tmp_path / "reports"
    settings.chroma_persist_dir = tmp_path / "chroma"
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()
    org = Organization(id=str(uuid.uuid4()), name="Portfolio Test Lab", slug="portfolio-test")
    lead = User(
        id=str(uuid.uuid4()),
        organization_id=org.id,
        email="lead@portfolio.local",
        full_name="Lead Tester",
        role=Role.LEAD_INVESTIGATOR,
        password_hash=hash_password("LeadSecret!2026"),
    )
    db.add_all([org, lead])
    db.commit()
    db.close()

    client = TestClient(create_app())
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "lead@portfolio.local", "password": "LeadSecret!2026"},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    return client, {"Authorization": f"Bearer {token}"}


def test_portfolio_vault_lock_auto_scenario_and_notebooks(tmp_path: Path):
    client, headers = _seed_auth_user(tmp_path)

    # 1. Create case with NO manual scenario_type -> must default to unidentified
    create_resp = client.post(
        "/api/v1/cases",
        headers=headers,
        json={
            "case_number": "CASE-AUTO-001",
            "title": "Suspicious Finance Email Intake",
            "description": "Initial intake without manual scenario classification",
        },
    )
    assert create_resp.status_code == 201
    case_data = create_resp.json()
    case_id = case_data["id"]
    assert case_data["scenario_type"] == "unidentified"
    assert case_data["vault_locked"] is False

    # 2. Portfolio stats reflect unidentified + unlocked case
    stats_resp = client.get("/api/v1/cases/stats", headers=headers)
    assert stats_resp.status_code == 200
    stats = stats_resp.json()
    assert stats["total_cases"] == 1
    assert stats["vault_locked_cases"] == 0
    assert stats["unidentified_scenario_cases"] == 1

    # 3. Upload phishing .eml evidence before locking vault
    eml_bytes = (
        b"From: CEO Urgent <ceo@evil-spoof-domain.com>\r\n"
        b"To: finance@demo-corp.local\r\n"
        b"Reply-To: attacker-collector@evil-spoof-domain.com\r\n"
        b"Subject: URGENT Wire Transfer Invoice Verification\r\n"
        b"Authentication-Results: spf=fail dkim=fail\r\n\r\n"
        b"Please click https://evil-spoof-domain.com/login to verify credentials.\r\n"
    )
    up_resp = client.post(
        f"/api/v1/cases/{case_id}/evidence/upload",
        headers=headers,
        files={"file": ("phish_alert.eml", eml_bytes, "message/rfc822")},
    )
    assert up_resp.status_code == 201

    # 4. Pipeline requiring vault lock must refuse before vault is sealed (409)
    blocked_pipe = client.post(
        f"/api/v1/cases/{case_id}/pipeline/run",
        headers=headers,
        json={"run_agents": False, "require_vault_lock": True},
    )
    assert blocked_pipe.status_code == 409

    # 5. Seal the Evidence Vault
    lock_resp = client.post(
        f"/api/v1/cases/{case_id}/lock-vault",
        headers=headers,
        json={"authorize_examination": True, "authorize_remote_transfer": False, "notes": "Sealing intake"},
    )
    assert lock_resp.status_code == 200
    assert lock_resp.json()["vault_locked"] is True

    # 6. Additional upload while vault is sealed must return 409 Conflict
    second_up = client.post(
        f"/api/v1/cases/{case_id}/evidence/upload",
        headers=headers,
        files={"file": ("extra.eml", eml_bytes, "message/rfc822")},
    )
    assert second_up.status_code == 409

    # 7. Run full investigation with require_vault_lock=True -> auto-identifies phishing scenario
    run_resp = client.post(
        f"/api/v1/cases/{case_id}/pipeline/run",
        headers=headers,
        json={
            "run_agents": False,
            "run_correlation": True,
            "run_graph": True,
            "run_rag": True,
            "update_sis": True,
            "require_vault_lock": True,
        },
    )
    assert run_resp.status_code == 200
    run_data = run_resp.json()
    assert run_data["scenario_type"] == "phishing"
    assert run_data["scenario_identification"]["confidence"] > 0.0
    assert run_data["sis_version_number"] == 1

    # Updated portfolio stats show 1 locked & 1 identified case
    stats_after = client.get("/api/v1/cases/stats", headers=headers).json()
    assert stats_after["vault_locked_cases"] == 1
    assert stats_after["identified_scenario_cases"] == 1
    assert stats_after["unidentified_scenario_cases"] == 0

    # 8. Reopen vault with mandatory rationale
    unlock_resp = client.post(
        f"/api/v1/cases/{case_id}/unlock-vault",
        headers=headers,
        json={"reason": "Supplemental firewall capture arrived from SOC"},
    )
    assert unlock_resp.status_code == 200
    assert unlock_resp.json()["vault_locked"] is False
    assert "Supplemental firewall capture" in unlock_resp.json()["vault_unlock_reason"]

    # 9. Downloadable Colab & Kaggle GPU Bridge notebooks + Remote Config validation
    nb_list = client.get("/api/v1/inference/notebooks", headers=headers)
    assert nb_list.status_code == 200
    ids = {n["id"] for n in nb_list.json()["notebooks"]}
    assert ids == {"colab", "kaggle"}
    for target in ("colab", "kaggle"):
        dl = client.get(f"/api/v1/inference/notebooks/{target}", headers=headers)
        assert dl.status_code == 200
        parsed_nb = json.loads(dl.content.decode("utf-8"))
        assert parsed_nb["nbformat"] == 4
        assert len(parsed_nb["cells"]) >= 4

    bad_cfg = client.post(
        "/api/v1/inference/remote-config",
        headers=headers,
        json={"provider": "colab_gpu", "base_url": "http://public-insecure.example.com", "api_key": "k"},
    )
    assert bad_cfg.status_code == 400

    ok_cfg = client.post(
        "/api/v1/inference/remote-config",
        headers=headers,
        json={"provider": "colab_gpu", "base_url": "https://test-bridge.trycloudflare.com", "api_key": "tok123"},
    )
    assert ok_cfg.status_code == 200
    assert ok_cfg.json()["endpoint"] == "https://test-bridge.trycloudflare.com"

