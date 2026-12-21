import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from sqlalchemy import (
    Boolean,
    DateTime,
    Enum as SAEnum,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.rbac import Role
from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


class ExecutionState(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    NOT_IN_SCOPE = "NOT_IN_SCOPE"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    STALE = "STALE"


class ScenarioType(str, Enum):
    UNIDENTIFIED = "unidentified"
    PHISHING = "phishing"
    RANSOMWARE = "ransomware"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    MIXED = "mixed"
    GENERAL = "general"


class InferenceProviderName(str, Enum):
    LOCAL_GPU = "local_gpu"
    COLAB_GPU = "colab_gpu"
    PROD_GPU = "prod_gpu"
    GOOGLE_AI_STUDIO = "google_ai_studio"
    NVIDIA_NIM = "nvidia_nim"
    XAI_GROK = "xai_grok"
    GROQ = "groq"


class SISStatus(str, Enum):
    DRAFT = "DRAFT"
    UNDER_REVIEW = "UNDER_REVIEW"
    APPROVED = "APPROVED"
    SUPERSEDED = "SUPERSEDED"


class ChallengeStatus(str, Enum):
    OPEN = "OPEN"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    RESOLVED = "RESOLVED"


class Organization(Base):
    """Multi-tenant organization isolation boundary."""

    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    slug: Mapped[str] = mapped_column(String(90), unique=True, nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    sso_enforced: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_required: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    users: Mapped[list["User"]] = relationship(back_populates="organization")
    cases: Mapped[list["Case"]] = relationship(back_populates="organization")


class User(Base):
    """Authenticated user with organization membership, RBAC role, and SSO/MFA hooks."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(180), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[Role] = mapped_column(SAEnum(Role, native_enum=False), nullable=False, default=Role.INVESTIGATOR)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # SSO / MFA readiness fields
    auth_provider: Mapped[str] = mapped_column(String(50), default="local", nullable=False)
    external_subject_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    token_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="users")


class Case(Base):
    """Digital forensic investigation case."""

    __tablename__ = "cases"
    __table_args__ = (UniqueConstraint("organization_id", "case_number", name="uq_org_case_number"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    case_number: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    scenario_type: Mapped[ScenarioType] = mapped_column(SAEnum(ScenarioType, native_enum=False), default=ScenarioType.UNIDENTIFIED, nullable=False)
    status: Mapped[str] = mapped_column(String(40), default="OPEN", nullable=False)
    vault_locked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    vault_locked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    vault_locked_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id"), nullable=True)
    vault_unlock_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    identified_scenario_confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    scenario_identification_rationale: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    selected_inference_provider: Mapped[InferenceProviderName] = mapped_column(
        SAEnum(InferenceProviderName, native_enum=False),
        default=InferenceProviderName.LOCAL_GPU,
        nullable=False,
    )
    created_by_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="cases")
    memberships: Mapped[list["CaseMembership"]] = relationship(back_populates="case", cascade="all, delete-orphan")
    evidence_items: Mapped[list["EvidenceItem"]] = relationship(back_populates="case", cascade="all, delete-orphan")


class CaseMembership(Base):
    """Scoped and revocable case access grant (mandatory for external collaborators)."""

    __tablename__ = "case_memberships"
    __table_args__ = (UniqueConstraint("case_id", "user_id", name="uq_case_user_membership"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    granted_by_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    scope: Mapped[str] = mapped_column(String(64), default="read_only", nullable=False)
    can_export_reports: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    can_challenge: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    case: Mapped["Case"] = relationship(back_populates="memberships")


class EvidenceItem(Base):
    """Registered forensic evidence with original vault preservation & working copy tracking."""

    __tablename__ = "evidence_items"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_uid: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    source_kind: Mapped[str] = mapped_column(String(32), default="web_upload", nullable=False)  # web_upload | desktop_local
    declared_type: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    detected_type: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    format_validated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    additional_hashes: Mapped[dict[str, str]] = mapped_column(JSON, default=dict, nullable=False)
    is_encrypted_at_rest: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    vault_key_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    wrapped_dek: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ciphertext_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    vault_hmac: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    original_storage_path: Mapped[str] = mapped_column(Text, nullable=False)
    working_copy_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    original_source_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    custody_status: Mapped[str] = mapped_column(String(40), default="REGISTERED", nullable=False)
    integrity_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    examination_authorized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    examination_authorized_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id"), nullable=True)
    remote_transfer_authorized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    remote_transfer_authorized_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id"), nullable=True)
    registered_by_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    registered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    case: Mapped["Case"] = relationship(back_populates="evidence_items")
    custody_events: Mapped[list["CustodyEvent"]] = relationship(back_populates="evidence", cascade="all, delete-orphan")


class CustodyEvent(Base):
    """Append-only forensic chain-of-custody and access event."""

    __tablename__ = "custody_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    sha256_observed: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    evidence: Mapped["EvidenceItem"] = relationship(back_populates="custody_events")


class AuditLog(Base):
    """Tenant and platform security/investigative audit trail with per-org hash chaining."""

    __tablename__ = "audit_logs"
    __table_args__ = (UniqueConstraint("organization_id", "sequence_number", name="uq_audit_org_seq"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    sequence_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1, index=True)
    case_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    actor_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    actor_role: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    action: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), default="SUCCESS", nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="0" * 64)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    hmac_signature: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    ledger_sync_state: Mapped[str] = mapped_column(String(32), nullable=False, default="SYNCED")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class InvestigationJob(Base):
    """Persistent background job and dependency-aware workflow gate record."""

    __tablename__ = "investigation_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id: Mapped[Optional[str]] = mapped_column(ForeignKey("evidence_items.id", ondelete="SET NULL"), nullable=True)
    job_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[ExecutionState] = mapped_column(SAEnum(ExecutionState, native_enum=False), default=ExecutionState.PENDING, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    parent_job_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    provider: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    summary_message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    error_detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    result_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_by_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class NormalizedArtifactRecord(Base):
    """Extracted and normalized forensic artifact with mandatory provenance fields."""

    __tablename__ = "normalized_artifacts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False, index=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("investigation_jobs.id", ondelete="CASCADE"), nullable=False, index=True)

    artifact_domain: Mapped[str] = mapped_column(String(40), nullable=False, index=True)  # network | memory | disk | logs | registry | email
    artifact_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    source_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    source_locator: Mapped[str] = mapped_column(String(512), nullable=False)
    extraction_tool: Mapped[str] = mapped_column(String(128), nullable=False)
    extractor_version: Mapped[str] = mapped_column(String(64), nullable=False)
    extraction_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    extraction_status: Mapped[str] = mapped_column(String(40), nullable=False)
    limitations: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    event_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class AgentExecution(Base):
    """Execution record for each H-MACFR domain agent and Supervisor run."""

    __tablename__ = "agent_executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("investigation_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[ExecutionState] = mapped_column(SAEnum(ExecutionState, native_enum=False), nullable=False)

    provider: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    model_name: Mapped[Optional[str]] = mapped_column(String(180), nullable=True)
    adapter_name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    runtime_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    quantization: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    execution_id: Mapped[str] = mapped_column(String(64), default=_uuid, nullable=False)
    investigation_run_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    evidence_version_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    batch_manifest: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    input_references: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    output_references: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    structured_output: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    limitations: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    failure_details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class CorrelationLink(Base):
    """Deterministic cross-artifact candidate relationship (causation guarded)."""

    __tablename__ = "correlation_links"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    source_artifact_id: Mapped[str] = mapped_column(ForeignKey("normalized_artifacts.id", ondelete="CASCADE"), nullable=False)
    target_artifact_id: Mapped[str] = mapped_column(ForeignKey("normalized_artifacts.id", ondelete="CASCADE"), nullable=False)
    link_type: Mapped[str] = mapped_column(String(64), nullable=False)  # SHARED_DOMAIN | SHARED_IP | SHARED_HASH | PROCESS_LINEAGE | PERSISTENCE_TO_BINARY | SOCKET_TO_PROCESS | TEMPORAL_PROXIMITY
    epistemic_label: Mapped[str] = mapped_column(String(40), default="AMBIGUOUS_UNKNOWN", nullable=False)
    causation_established: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    uncertainty_score: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    matching_method: Mapped[str] = mapped_column(String(64), default="UNSPECIFIED", nullable=False)
    missing_factors: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    supporting_evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class SISVersion(Base):
    """Versioned, inspectable, auditable Structured Investigation State (SIS)."""

    __tablename__ = "sis_versions"
    __table_args__ = (UniqueConstraint("case_id", "version_number", name="uq_case_sis_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[SISStatus] = mapped_column(SAEnum(SISStatus, native_enum=False), default=SISStatus.DRAFT, nullable=False)
    state_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    xai_trace: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    snapshot_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    change_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    approved_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class InvestigatorChallenge(Base):
    """Investigator or reviewer challenge raised against an SIS finding or claim."""

    __tablename__ = "investigator_challenges"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    sis_version_id: Mapped[str] = mapped_column(ForeignKey("sis_versions.id", ondelete="CASCADE"), nullable=False, index=True)
    target_claim_id: Mapped[str] = mapped_column(String(120), nullable=False)
    challenge_reason: Mapped[str] = mapped_column(Text, nullable=False)
    alternative_hypothesis: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[ChallengeStatus] = mapped_column(SAEnum(ChallengeStatus, native_enum=False), default=ChallengeStatus.OPEN, nullable=False)
    resolution_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    raised_by_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    resolved_by_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class ReportSnapshot(Base):
    """Immutable forensic reconstruction report generated from a frozen SIS version."""

    __tablename__ = "report_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    sis_version_id: Mapped[str] = mapped_column(ForeignKey("sis_versions.id"), nullable=False)
    sis_version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    is_approved_snapshot: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    unreviewed_disclosure: Mapped[str] = mapped_column(Text, default="", nullable=False)
    report_format: Mapped[str] = mapped_column(String(32), default="json+pdf", nullable=False)
    report_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    json_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    pdf_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    json_path: Mapped[str] = mapped_column(Text, nullable=False)
    pdf_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    manifest_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    generated_by_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

