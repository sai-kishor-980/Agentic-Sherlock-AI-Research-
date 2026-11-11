from datetime import datetime, timezone
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


ExtractionStatus = Literal[
    "COMPLETED",
    "COMPLETED_WITH_LIMITATIONS",
    "INSUFFICIENT_EVIDENCE",
    "NOT_IN_SCOPE",
    "FAILED",
]


class NormalizedArtifact(BaseModel):
    """Canonical artifact record carrying mandatory forensic provenance."""

    evidence_id: str
    artifact_domain: Literal["network", "memory", "disk", "logs", "registry", "email"]
    artifact_type: str
    source_filename: str
    source_hash: str
    source_locator: str
    extraction_tool: str
    extractor_version: str
    extraction_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    extraction_status: ExtractionStatus
    limitations: list[str] = Field(default_factory=list)
    event_timestamp: Optional[datetime] = None
    summary: str
    payload: dict[str, Any] = Field(default_factory=dict)


class ExtractionReport(BaseModel):
    """Structured result emitted by the integrated extraction pipeline for one evidence item."""

    evidence_id: str
    evidence_type: str
    source_filename: str
    source_hash: str
    status: ExtractionStatus
    artifacts: list[NormalizedArtifact] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    statistics: dict[str, Any] = Field(default_factory=dict)
    raw_output_dir: Optional[str] = None

