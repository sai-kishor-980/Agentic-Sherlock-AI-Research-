from datetime import datetime, timezone
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


ProviderName = Literal[
    "local_gpu",
    "colab_gpu",
    "prod_gpu",
    "google_ai_studio",
    "nvidia_nim",
    "xai_grok",
    "groq",
]
AdapterKey = Literal["network", "memory", "disk", "logs", "registry", "base_cybersecurity"]


class InferenceRequest(BaseModel):
    execution_id: str
    provider: ProviderName
    agent_name: str
    adapter_name: AdapterKey
    system_prompt: str
    user_prompt: str
    json_schema: dict[str, Any] = Field(default_factory=dict)
    max_new_tokens: int = Field(default=1200, ge=64, le=8192)
    temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    evidence_ids: list[str] = Field(default_factory=list)
    remote_transfer_authorized: bool = False


class InferenceResponse(BaseModel):
    execution_id: str
    status: Literal["COMPLETED", "FAILED", "BLOCKED"]
    provider: ProviderName
    model_name: str
    adapter_name: str
    runtime_version: str
    quantization: str
    raw_text: str = ""
    structured_json: Optional[dict[str, Any]] = None
    failure_details: Optional[str] = None
    latency_ms: float = 0.0
    provenance: dict[str, Any] = Field(default_factory=dict)
    completed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ProviderStatus(BaseModel):
    provider: ProviderName
    available: bool
    configured: bool
    endpoint: Optional[str] = None
    cuda_available: Optional[bool] = None
    device_name: Optional[str] = None
    loaded_base_models: list[str] = Field(default_factory=list)
    available_adapters: list[str] = Field(default_factory=list)
    details: str

