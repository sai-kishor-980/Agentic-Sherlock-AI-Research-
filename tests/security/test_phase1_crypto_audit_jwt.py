import base64
import concurrent.futures
import hashlib
import io
import json
import os
import secrets
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
from app.core.rbac import Role
from app.core.security import hash_password
from app.core.vault_crypto import (
    VaultConfigurationError,
    decode_256bit_key_material,
    validate_production_security_settings,
)
from app.db.base import Base
from app.db.session import build_engine, get_db
from app.main import create_app
from app.models.entities import EvidenceItem, Organization, User
from app.services.audit_service import (
    reconcile_audit_mirror,
    record_audit_event,
    verify_audit_chain,
)


def _gen_b64_key() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def _build_isolated_app(tmp_path: Path, env_overrides: dict[str, str] | None = None):
    db_path = tmp_path / "phase1_sec.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["EVIDENCE_STORAGE_ROOT"] = str(tmp_path / "evidence")
    os.environ["CASE_WORKSPACE_ROOT"] = str(tmp_path / "workspaces")
    os.environ["REPORTS_STORAGE_ROOT"] = str(tmp_path / "reports")
    os.environ["AUDIT_LEDGER_PATH"] = str(tmp_path / "audit_ledger.jsonl")
    if env_overrides:
        for k, v in env_overrides.items():
            os.environ[k] = v
    get_settings.cache_clear()
    settings = get_settings()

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
    return TestClient(app), SessionCls, settings


def test_256bit_key_validation_and_fail_closed_production(tmp_path: Path, monkeypatch):
    # Technical Correction #1: naive 32-char UTF-8 string must NOT pass as a valid 256-bit key
    with pytest.raises(VaultConfigurationError):
        decode_256bit_key_material("A" * 32, label="naive_32_char")
    with pytest.raises(VaultConfigurationError):
        decode_256bit_key_material("1234567890abcdef" * 2, label="naive_32_hex_chars_only_128bit")
    with pytest.raises(VaultConfigurationError):
        decode_256bit_key_material("00" * 32, label="all_zeros")

    # Valid 64-hex and URL-safe base64 256-bit keys decode to exactly 32 bytes
    assert len(decode_256bit_key_material(secrets.token_hex(32), label="valid_hex")) == 32
    assert len(decode_256bit_key_material(_gen_b64_key(), label="valid_b64")) == 32

    # Production startup must fail closed when keys or secrets are missing/default
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "change-me-dev-insecure")
    monkeypatch.setenv("AUDIT_LEDGER_PATH", str(tmp_path / "prod_ledger.jsonl"))
    get_settings.cache_clear()
    with pytest.raises(VaultConfigurationError):
        validate_production_security_settings(get_settings())

    # Provide proper prod keys -> startup check passes cleanly
    kek_v1 = _gen_b64_key()
    monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("AUDIT_HMAC_KEY", _gen_b64_key())
    monkeypatch.setenv("VAULT_ACTIVE_KEY_ID", "kek-v1")
    monkeypatch.setenv("VAULT_KEK_KEYRING_JSON", json.dumps({"kek-v1": kek_v1}))
    get_settings.cache_clear()
    validate_production_security_settings(get_settings())


def test_aes256_gcm_vault_tamper_detection_and_kek_rotation(tmp_path: Path, monkeypatch):
    kek_v1 = _gen_b64_key()
    kek_v2 = _gen_b64_key()
    keyring_json = json.dumps({"kek-v1": kek_v1, "kek-v2": kek_v2})

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("VAULT_ENCRYPTION_ENABLED", "true")
    monkeypatch.setenv("VAULT_ACTIVE_KEY_ID", "kek-v1")
    monkeypatch.setenv("VAULT_KEK_KEYRING_JSON", keyring_json)
    monkeypatch.setenv("AUDIT_HMAC_KEY", _gen_b64_key())

    client, SessionCls, _ = _build_isolated_app(tmp_path)

    with SessionCls() as db:
        org = Organization(id=str(uuid.uuid4()), name="Vault Org", slug="vault-org")
        db.add(org)
        db.flush()
        admin = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="admin@vault.local",
            full_name="Vault Admin",
            password_hash=hash_password("VaultPass123!"),
            role=Role.ORG_ADMIN,
        )
        lead = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="lead@vault.local",
            full_name="Vault Lead",
            password_hash=hash_password("VaultPass123!"),
            role=Role.LEAD_INVESTIGATOR,
        )
        db.add_all([admin, lead])
        db.commit()
        org_id = org.id

    login_admin = client.post("/api/v1/auth/login", json={"email": "admin@vault.local", "password": "VaultPass123!"})
    assert login_admin.status_code == 200
    admin_hdr = {"Authorization": f"Bearer {login_admin.json()['access_token']}"}

    login_lead = client.post("/api/v1/auth/login", json={"email": "lead@vault.local", "password": "VaultPass123!"})
    lead_hdr = {"Authorization": f"Bearer {login_lead.json()['access_token']}"}

    c_res = client.post(
        "/api/v1/cases",
        headers=lead_hdr,
        json={"case_number": "CASE-VAULT-01", "title": "Encrypted Vault Case", "scenario_type": "phishing"},
    )
    assert c_res.status_code == 201
    case_id = c_res.json()["id"]

    sample_bytes = b"From: ceo@spoof.example\r\nSubject: Wire Urgent\r\n" + secrets.token_bytes(256)
    expected_pt_sha256 = hashlib.sha256(sample_bytes).hexdigest()

    up = client.post(
        f"/api/v1/cases/{case_id}/evidence/upload",
        headers=lead_hdr,
        files={"file": ("phish_secret.eml", sample_bytes, "message/rfc822")},
    )
    assert up.status_code == 201, up.text
    ev_json = up.json()
    assert ev_json["is_encrypted_at_rest"] is True
    assert ev_json["vault_key_id"] == "kek-v1"
    assert ev_json["sha256"] == expected_pt_sha256
    assert ev_json["ciphertext_sha256"] and ev_json["ciphertext_sha256"] != expected_pt_sha256
    assert "sha512" in ev_json["additional_hashes"]

    # Confirm raw file on vault original path is AES-256-GCM ciphertext, NOT plaintext!
    with SessionCls() as db:
        ev_row = db.get(EvidenceItem, ev_json["id"])
        assert ev_row is not None
        disk_raw = Path(ev_row.original_storage_path).read_bytes()
        assert disk_raw.startswith(b"SHRLKENC")
        assert b"ceo@spoof.example" not in disk_raw
        orig_path_str = ev_row.original_storage_path
        work_path_str = ev_row.working_copy_path

    # Verify via API -> ciphertext & decrypted plaintext both intact
    ver1 = client.post(f"/api/v1/cases/{case_id}/evidence/{ev_json['id']}/verify", headers=lead_hdr)
    assert ver1.status_code == 200
    assert ver1.json()["original_intact"] is True
    assert ver1.json()["ciphertext_intact"] is True

    # Zero-downtime KEK rotation kek-v1 -> kek-v2 via /api/v1/vault/rotate-key
    rot = client.post("/api/v1/vault/rotate-key", headers=admin_hdr, json={"target_key_id": "kek-v2"})
    assert rot.status_code == 200, rot.text
    assert rot.json()["rotated_evidence_count"] == 1
    assert rot.json()["target_key_id"] == "kek-v2"

    # Integrity still verifies cleanly under kek-v2
    ver2 = client.post(f"/api/v1/cases/{case_id}/evidence/{ev_json['id']}/verify", headers=lead_hdr)
    assert ver2.status_code == 200 and ver2.json()["original_intact"] is True

    # Tamper working copy plaintext byte -> working_copy_intact=False while original ciphertext stays True
    wc_bytes = bytearray(Path(work_path_str).read_bytes())
    wc_bytes[0] ^= 0xFF
    Path(work_path_str).write_bytes(bytes(wc_bytes))
    ver_wc = client.post(f"/api/v1/cases/{case_id}/evidence/{ev_json['id']}/verify", headers=lead_hdr)
    assert ver_wc.json()["original_intact"] is True
    assert ver_wc.json()["working_copy_intact"] is False

    # Tamper 1 byte of original ciphertext on disk -> both ciphertext_intact and original_intact detect tamper
    os.chmod(orig_path_str, 0o600)
    ct_bytes = bytearray(Path(orig_path_str).read_bytes())
    ct_bytes[-10] ^= 0x55
    Path(orig_path_str).write_bytes(bytes(ct_bytes))
    ver_ct = client.post(f"/api/v1/cases/{case_id}/evidence/{ev_json['id']}/verify", headers=lead_hdr)
    assert ver_ct.json()["original_intact"] is False
    assert ver_ct.json()["ciphertext_intact"] is False


def test_concurrent_audit_chains_crash_recovery_and_tamper_lockdown(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AUDIT_HMAC_KEY", _gen_b64_key())
    client, SessionCls, settings = _build_isolated_app(tmp_path)

    with SessionCls() as db:
        org1 = Organization(id=str(uuid.uuid4()), name="Org One", slug="org-one")
        org2 = Organization(id=str(uuid.uuid4()), name="Org Two", slug="org-two")
        db.add_all([org1, org2])
        db.flush()
        admin = User(
            id=str(uuid.uuid4()),
            organization_id=org1.id,
            email="secadmin@org1.local",
            full_name="Sec Admin",
            password_hash=hash_password("SecPass123!"),
            role=Role.ORG_ADMIN,
        )
        lead = User(
            id=str(uuid.uuid4()),
            organization_id=org1.id,
            email="seclead@org1.local",
            full_name="Sec Lead",
            password_hash=hash_password("SecPass123!"),
            role=Role.LEAD_INVESTIGATOR,
        )
        db.add_all([admin, lead])
        db.commit()
        org1_id, org2_id = org1.id, org2.id

    # Multi-thread concurrent audit writes across both organizations
    def _worker_write(target_org: str, idx: int):
        with SessionCls() as s:
            record_audit_event(
                s,
                organization_id=target_org,
                action=f"concurrent.op.{idx}",
                resource_type="test",
                resource_id=str(idx),
            )
            s.commit()

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(_worker_write, org1_id if i % 2 == 0 else org2_id, i) for i in range(18)]
        for f in futs:
            f.result()

    # Check both org chains are strictly INTACT
    with SessionCls() as db:
        v1 = verify_audit_chain(db, organization_id=org1_id)
        v2 = verify_audit_chain(db, organization_id=org2_id)
        assert v1["status"] == "INTACT", v1
        assert v2["status"] == "INTACT", v2
        assert v1["db_row_count"] == 9
        assert v2["db_row_count"] == 9

    admin_tok = client.post("/api/v1/auth/login", json={"email": "secadmin@org1.local", "password": "SecPass123!"}).json()["access_token"]
    lead_tok = client.post("/api/v1/auth/login", json={"email": "seclead@org1.local", "password": "SecPass123!"}).json()["access_token"]
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    lead_hdr = {"Authorization": f"Bearer {lead_tok}"}

    # Simulate partial crash line at tail of audit_ledger.jsonl -> RECOVERABLE_TRAILING_CRASH_TAIL
    ledger = Path(settings.audit_ledger_path)
    with ledger.open("ab") as fh:
        fh.write(b'{"id":"partial-crash-trunc')

    ver_crash = client.get("/api/v1/audit/verify", headers=admin_hdr)
    assert ver_crash.status_code == 200
    assert ver_crash.json()["status"] == "RECOVERABLE_TRAILING_CRASH_TAIL"

    rec_res = client.post("/api/v1/audit/reconcile", headers=admin_hdr)
    assert rec_res.status_code == 200
    assert rec_res.json()["trimmed_trailing_crash_line"] is True
    assert rec_res.json()["post_reconcile_status"]["status"] == "INTACT"

    # Simulate direct SQL tampering in DB -> TAMPER_DETECTED -> writes blocked with 423, reads preserved!
    with SessionCls() as db:
        db.execute(
            text("UPDATE audit_logs SET action = 'tampered.action' WHERE organization_id = :oid AND sequence_number = 2"),
            {"oid": org1_id},
        )
        db.commit()

    ver_tamper = client.get("/api/v1/audit/verify", headers=lead_hdr)
    assert ver_tamper.status_code == 200
    assert ver_tamper.json()["status"] == "TAMPER_DETECTED"
    assert ver_tamper.json()["mismatch_count"] >= 1

    # Read-only GET /cases preserved during tamper lockdown
    assert client.get("/api/v1/cases", headers=lead_hdr).status_code == 200
    # Mutating case creation locked with 423 Locked!
    blocked_create = client.post(
        "/api/v1/cases",
        headers=lead_hdr,
        json={"case_number": "CASE-LOCKED", "title": "Should Lock", "scenario_type": "phishing"},
    )
    assert blocked_create.status_code == 423


def test_jwt_token_version_revocation_logout_all_and_role_change(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AUDIT_HMAC_KEY", _gen_b64_key())
    client, SessionCls, _ = _build_isolated_app(tmp_path)

    with SessionCls() as db:
        org = Organization(id=str(uuid.uuid4()), name="JWT Org", slug="jwt-org")
        db.add(org)
        db.flush()
        admin = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="jwtadmin@org.local",
            full_name="JWT Admin",
            password_hash=hash_password("OldPass123!"),
            role=Role.ORG_ADMIN,
        )
        inv = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="jwtinv@org.local",
            full_name="JWT Investigator",
            password_hash=hash_password("InvPass123!"),
            role=Role.INVESTIGATOR,
        )
        db.add_all([admin, inv])
        db.commit()
        inv_id = inv.id

    tok_inv1 = client.post("/api/v1/auth/login", json={"email": "jwtinv@org.local", "password": "InvPass123!"}).json()["access_token"]
    tok_admin = client.post("/api/v1/auth/login", json={"email": "jwtadmin@org.local", "password": "OldPass123!"}).json()["access_token"]

    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_inv1}"}).status_code == 200

    # Admin updates investigator role -> token_version bumps -> old token rejected 401
    patch_u = client.patch(
        f"/api/v1/auth/users/{inv_id}",
        headers={"Authorization": f"Bearer {tok_admin}"},
        json={"role": "reviewer"},
    )
    assert patch_u.status_code == 200 and patch_u.json()["token_version"] == 2
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_inv1}"}).status_code == 401

    # Fresh login + logout-all revokes token immediately
    tok_inv2 = client.post("/api/v1/auth/login", json={"email": "jwtinv@org.local", "password": "InvPass123!"}).json()["access_token"]
    la = client.post("/api/v1/auth/logout-all", headers={"Authorization": f"Bearer {tok_inv2}"})
    assert la.status_code == 200 and la.json()["revoked"] is True
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_inv2}"}).status_code == 401
