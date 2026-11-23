from datetime import datetime
from typing import Optional
from pydantic import BaseModel


class ReportGenerateRequest(BaseModel):
    sis_version_id: Optional[str] = None
    include_pdf: bool = True


class ReportSnapshotRead(BaseModel):
    id: str
    case_id: str
    sis_version_id: str
    sis_version_number: int
    is_approved_snapshot: bool
    unreviewed_disclosure: str
    report_format: str
    report_hash: str
    json_hash: Optional[str] = None
    pdf_hash: Optional[str] = None
    json_path: str
    pdf_path: Optional[str]
    manifest_path: Optional[str] = None
    generated_by_id: str
    created_at: datetime

    model_config = {"from_attributes": True}
