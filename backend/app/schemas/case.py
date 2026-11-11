from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field

from app.models.entities import InferenceProviderName, ScenarioType


class CaseCreate(BaseModel):
    case_number: str = Field(min_length=3, max_length=64)
    title: str = Field(min_length=3, max_length=255)
    description: str = ""
    scenario_type: ScenarioType = ScenarioType.PHISHING
    selected_inference_provider: InferenceProviderName = InferenceProviderName.LOCAL_GPU


class CaseUpdateProvider(BaseModel):
    selected_inference_provider: InferenceProviderName


class CaseRead(BaseModel):
    id: str
    organization_id: str
    case_number: str
    title: str
    description: str
    scenario_type: ScenarioType
    status: str
    selected_inference_provider: InferenceProviderName
    created_by_id: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class CaseMembershipGrant(BaseModel):
    user_id: str
    scope: str = Field(default="read_only", pattern=r"^(read_only|review|analyst)$")
    can_export_reports: bool = False
    can_challenge: bool = False
    expires_at: Optional[datetime] = None


class CaseMembershipRead(BaseModel):
    id: str
    case_id: str
    user_id: str
    granted_by_id: str
    scope: str
    can_export_reports: bool
    can_challenge: bool
    expires_at: Optional[datetime]
    revoked_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}

