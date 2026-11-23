from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, Field


class EvidenceRegisterLocalRequest(BaseModel):
    local_path: str = Field(min_length=1)
    declared_type: Optional[str] = None
    source_kind: str = Field(default="desktop_local", pattern=r"^(desktop_local|server_local)$")


class EvidenceAuthorizeRequest(BaseModel):
    examination_authorized: bool = True
    remote_transfer_authorized: bool = False
    authorization_notes: str = ""


class CustodyEventRead(BaseModel):
    id: str
    evidence_id: str
    action: str
    actor_id: str
    sha256_observed: str
    details: dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}


class EvidenceRead(BaseModel):
    id: str
    organization_id: str
    case_id: str
    evidence_uid: str
    filename: str
    source_kind: str
    declared_type: Optional[str]
    detected_type: str
    format_validated: bool
    file_size_bytes: int
    sha256: str
    additional_hashes: dict[str, str] = Field(default_factory=dict)
    is_encrypted_at_rest: bool = False
    vault_key_id: Optional[str] = None
    ciphertext_sha256: Optional[str] = None
    custody_status: str
    integrity_verified: bool
    examination_authorized: bool
    remote_transfer_authorized: bool
    working_copy_path: Optional[str]
    registered_by_id: str
    registered_at: datetime

    model_config = {"from_attributes": True}


class IntegrityCheckResponse(BaseModel):
    evidence_id: str
    expected_sha256: str
    observed_original_sha256: str
    observed_working_sha256: Optional[str]
    original_intact: bool
    working_copy_intact: Optional[bool]
    is_encrypted_at_rest: bool = False
    vault_key_id: Optional[str] = None
    expected_ciphertext_sha256: Optional[str] = None
    observed_ciphertext_sha256: Optional[str] = None
    ciphertext_intact: Optional[bool] = None
    failure_reason: Optional[str] = None
    checked_at: datetime


class VaultKeyRotateRequest(BaseModel):
    target_key_id: Optional[str] = None
