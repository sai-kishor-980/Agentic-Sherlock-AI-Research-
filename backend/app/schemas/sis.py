from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, Field

from app.models.entities import ChallengeStatus, SISStatus


class SISVersionRead(BaseModel):
    id: str
    case_id: str
    version_number: int
    status: SISStatus
    state_payload: dict[str, Any]
    xai_trace: dict[str, Any]
    snapshot_hash: str
    change_summary: str
    created_by_id: str
    approved_by_id: Optional[str]
    approved_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


class ChallengeCreate(BaseModel):
    sis_version_id: str
    target_claim_id: str = Field(min_length=1, max_length=120)
    challenge_reason: str = Field(min_length=5)
    alternative_hypothesis: Optional[str] = None


class ChallengeResolveRequest(BaseModel):
    status: ChallengeStatus
    resolution_notes: str = Field(min_length=3)


class ChallengeRead(BaseModel):
    id: str
    case_id: str
    sis_version_id: str
    target_claim_id: str
    challenge_reason: str
    alternative_hypothesis: Optional[str]
    status: ChallengeStatus
    resolution_notes: Optional[str]
    raised_by_id: str
    resolved_by_id: Optional[str]
    created_at: datetime
    resolved_at: Optional[datetime]

    model_config = {"from_attributes": True}


class SISApproveRequest(BaseModel):
    sis_version_id: str
    approval_notes: str = ""
    force_partial: bool = False


class AssistantQueryRequest(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    conversation_history: list[dict[str, str]] = Field(default_factory=list)
    allow_llm: bool = True


class AssistantQueryResponse(BaseModel):
    answer: str
    grounded_evidence_ids: list[str]
    retrieval_trace: list[dict[str, Any]]
    limitations: list[str]
    inference_used: bool
    provider: Optional[str] = None
    mode: str = "deterministic"
    sis_version: Optional[int] = None
    recommended_xai_targets: list[dict[str, Any]] = Field(default_factory=list)

