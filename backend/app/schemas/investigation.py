from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, Field

from app.models.entities import ExecutionState, InferenceProviderName


class PipelineRunRequest(BaseModel):
    provider: Optional[InferenceProviderName] = None
    run_agents: bool = True
    run_correlation: bool = True
    run_graph: bool = True
    run_rag: bool = True
    update_sis: bool = True
    exhaustive_batches: bool = False
    require_vault_lock: bool = False


class RemoteInferenceConfigRequest(BaseModel):
    provider: InferenceProviderName = InferenceProviderName.COLAB_GPU
    base_url: str = Field(min_length=1, max_length=512)
    api_key: str = Field(default="", max_length=512)


class JobRead(BaseModel):
    id: str
    case_id: str
    evidence_id: Optional[str]
    job_type: str
    status: ExecutionState
    version: int
    provider: Optional[str]
    summary_message: str
    error_detail: Optional[str]
    result_metadata: dict[str, Any]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


class NormalizedArtifactRead(BaseModel):
    id: str
    case_id: str
    evidence_id: str
    job_id: str
    artifact_domain: str
    artifact_type: str
    source_filename: str
    source_hash: str
    source_locator: str
    extraction_tool: str
    extractor_version: str
    extraction_timestamp: datetime
    extraction_status: str
    limitations: list[str]
    event_timestamp: Optional[datetime]
    summary: str
    payload: dict[str, Any]

    model_config = {"from_attributes": True}


class AgentExecutionRead(BaseModel):
    id: str
    case_id: str
    job_id: str
    agent_name: str
    version: int
    status: ExecutionState
    provider: Optional[str]
    model_name: Optional[str]
    adapter_name: Optional[str]
    runtime_version: Optional[str]
    quantization: Optional[str]
    execution_id: str
    investigation_run_id: Optional[str] = None
    evidence_version_hash: Optional[str] = None
    batch_manifest: dict[str, Any] = Field(default_factory=dict)
    input_references: list[str]
    output_references: list[str]
    structured_output: dict[str, Any]
    limitations: list[str]
    failure_details: Optional[str]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]

    model_config = {"from_attributes": True}


class CorrelationLinkRead(BaseModel):
    id: str
    case_id: str
    version: int
    source_artifact_id: str
    target_artifact_id: str
    link_type: str
    epistemic_label: str = "AMBIGUOUS_UNKNOWN"
    causation_established: bool
    confidence: float
    uncertainty_score: float = 0.5
    matching_method: str = "UNSPECIFIED"
    missing_factors: list[str] = Field(default_factory=list)
    rationale: str
    supporting_evidence_ids: list[str]
    metadata_json: dict[str, Any]

    model_config = {"from_attributes": True}

