from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class AgentFinding(BaseModel):
    finding_id: str
    title: str
    statement: str
    confidence: float = Field(ge=0.0, le=1.0)
    classification: Literal["ESTABLISHED_FACT", "AI_HYPOTHESIS"]
    supporting_artifact_ids: list[str] = Field(default_factory=list)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    source_locator: Optional[str] = None
    source_filename: Optional[str] = None
    entities: list[str] = Field(default_factory=list)
    timestamp: Optional[str] = None
    alternative_explanation: Optional[str] = None
    unknowns: list[str] = Field(default_factory=list)


class DomainAgentInput(BaseModel):
    case_id: str
    scenario_type: str
    agent_name: str
    adapter_name: str
    provider: str
    evidence_ids: list[str]
    artifacts: list[dict[str, Any]]
    remote_transfer_authorized: bool


class DomainAgentOutput(BaseModel):
    agent_name: str
    adapter_name: str
    status: str  # COMPLETED | INSUFFICIENT_EVIDENCE | NOT_IN_SCOPE | FAILED | BLOCKED
    model_reasoning_executed: bool = False
    deterministic_summary: str = ""
    findings: list[AgentFinding] = Field(default_factory=list)
    extracted_entities: list[dict[str, Any]] = Field(default_factory=list)
    timeline_events: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    raw_model_output: Optional[dict[str, Any]] = None
    failure_details: Optional[str] = None

