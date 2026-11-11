import io
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
from app.core.rbac import Role
from app.core.security import create_access_token, hash_password
from app.db.base import Base
from app.db.session import build_engine, get_db
from app.main import create_app
from app.models.entities import Organization, User


def _setup_test_app(tmp_path: Path):
    db_path = tmp_path / "test_phase1.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["EVIDENCE_STORAGE_ROOT"] = str(tmp_path / "evidence")
    os.environ["CASE_WORKSPACE_ROOT"] = str(tmp_path / "workspaces")
    os.environ["REPORTS_STORAGE_ROOT"] = str(tmp_path / "reports")
    get_settings.cache_clear()

    engine = build_engine(os.environ["DATABASE_URL"])
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app()

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    return TestClient(app), TestingSession


def _auth_header(user: User) -> dict[str, str]:
    token = create_access_token(
        subject=user.id,
        organization_id=user.organization_id,
        role=user.role.value,
    )
    return {"Authorization": f"Bearer {token}"}


def test_rbac_tenant_isolation_and_custody(tmp_path: Path):
    client, SessionCls = _setup_test_app(tmp_path)

    with SessionCls() as db:
        org_a = Organization(name="Org Alpha", slug="org-alpha")
        org_b = Organization(name="Org Beta", slug="org-beta")
        db.add_all([org_a, org_b])
        db.flush()

        p_admin = User(
            organization_id=org_a.id,
            email="padmin@sherlock.local",
            full_name="Platform Admin",
            password_hash=hash_password("StrongPass123!"),
            role=Role.PLATFORM_ADMIN,
        )
        lead_a = User(
            organization_id=org_a.id,
            email="lead_a@alpha.local",
            full_name="Lead A",
            password_hash=hash_password("StrongPass123!"),
            role=Role.LEAD_INVESTIGATOR,
        )
        inv_b = User(
            organization_id=org_b.id,
            email="inv_b@beta.local",
            full_name="Investigator B",
            password_hash=hash_password("StrongPass123!"),
            role=Role.INVESTIGATOR,
        )
        ext_collab = User(
            organization_id=org_b.id,
            email="collab@external.local",
            full_name="External Reviewer",
            password_hash=hash_password("StrongPass123!"),
            role=Role.EXTERNAL_COLLABORATOR,
        )
        db.add_all([p_admin, lead_a, inv_b, ext_collab])
        db.commit()
        db.refresh(p_admin)
        db.refresh(lead_a)
        db.refresh(inv_b)
        db.refresh(ext_collab)

    # Lead A creates a phishing case
    res = client.post(
        "/api/v1/cases",
        json={
            "case_number": "CASE-PHISH-001",
            "title": "Suspected CEO Spear-Phishing",
            "scenario_type": "phishing",
        },
        headers=_auth_header(lead_a),
    )
    assert res.status_code == 201, res.text
    case_id = res.json()["id"]

    # Platform admin MUST NOT automatically access private case evidence
    assert client.get("/api/v1/cases", headers=_auth_header(p_admin)).status_code == 403
    assert client.get(f"/api/v1/cases/{case_id}/evidence", headers=_auth_header(p_admin)).status_code == 403

    # Tenant B investigator MUST NOT access Org A case
    assert client.get(f"/api/v1/cases/{case_id}", headers=_auth_header(inv_b)).status_code == 403

    # Register phishing email evidence
    sample_eml = b"From: ceo@spoof-example.com\r\nTo: victim@alpha.local\r\nSubject: Urgent Wire\r\n\r\nClick https://login.spoof-example.com"
    up_res = client.post(
        f"/api/v1/cases/{case_id}/evidence/upload",
        files={"file": ("phish.eml", io.BytesIO(sample_eml), "message/rfc822")},
        headers=_auth_header(lead_a),
    )
    assert up_res.status_code == 201, up_res.text
    ev = up_res.json()
    assert ev["detected_type"] == "email"
    assert ev["integrity_verified"] is True
    assert ev["examination_authorized"] is False
    assert ev["remote_transfer_authorized"] is False
    assert ev["working_copy_path"] is not None

    # Verify integrity check & custody log
    ver = client.post(
        f"/api/v1/cases/{case_id}/evidence/{ev['id']}/verify",
        headers=_auth_header(lead_a),
    )
    assert ver.status_code == 200
    assert ver.json()["original_intact"] is True
    assert ver.json()["working_copy_intact"] is True

    authz = client.post(
        f"/api/v1/cases/{case_id}/evidence/{ev['id']}/authorize",
        json={"examination_authorized": True, "remote_transfer_authorized": False, "authorization_notes": "Local analysis only"},
        headers=_auth_header(lead_a),
    )
    assert authz.status_code == 200
    assert authz.json()["examination_authorized"] is True
    assert authz.json()["remote_transfer_authorized"] is False

    custody = client.get(
        f"/api/v1/cases/{case_id}/evidence/{ev['id']}/custody",
        headers=_auth_header(lead_a),
    )
    assert custody.status_code == 200
    actions = [c["action"] for c in custody.json()]
    assert "REGISTERED" in actions
    assert "WORKING_COPY_CREATED" in actions
    assert "EXAMINATION_AUTHORIZED" in actions

    # External collaborator cannot access before grant
    assert client.get(f"/api/v1/cases/{case_id}", headers=_auth_header(ext_collab)).status_code == 403

    # Grant scoped membership
    grant = client.post(
        f"/api/v1/cases/{case_id}/memberships",
        json={
            "user_id": ext_collab.id,
            "scope": "read_only",
            "can_export_reports": False,
            "can_challenge": True,
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
        },
        headers=_auth_header(lead_a),
    )
    assert grant.status_code == 201
    membership_id = grant.json()["id"]

    # Collaborator can read case & evidence, cannot authorize evidence
    assert client.get(f"/api/v1/cases/{case_id}", headers=_auth_header(ext_collab)).status_code == 200
    assert (
        client.post(
            f"/api/v1/cases/{case_id}/evidence/{ev['id']}/authorize",
            json={"examination_authorized": True, "remote_transfer_authorized": True},
            headers=_auth_header(ext_collab),
        ).status_code
        == 403
    )

    # Revoke access and verify immediate block
    rev = client.post(
        f"/api/v1/cases/{case_id}/memberships/{membership_id}/revoke",
        headers=_auth_header(lead_a),
    )
    assert rev.status_code == 200
    assert client.get(f"/api/v1/cases/{case_id}", headers=_auth_header(ext_collab)).status_code == 403

