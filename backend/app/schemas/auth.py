from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field

from app.core.rbac import Role


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    slug: str = Field(min_length=2, max_length=90, pattern=r"^[a-z0-9-]+$")
    sso_enforced: bool = False
    mfa_required: bool = False


class OrganizationRead(BaseModel):
    id: str
    name: str
    slug: str
    is_active: bool
    sso_enforced: bool
    mfa_required: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class OrganizationUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=180)
    is_active: Optional[bool] = None
    sso_enforced: Optional[bool] = None
    mfa_required: Optional[bool] = None


class UserCreate(BaseModel):
    organization_id: str
    email: str = Field(min_length=4, max_length=255)
    full_name: str = Field(min_length=2, max_length=180)
    password: str = Field(min_length=8, max_length=128)
    role: Role = Role.INVESTIGATOR
    auth_provider: str = "local"
    external_subject_id: Optional[str] = None
    mfa_enabled: bool = False


class UserRead(BaseModel):
    id: str
    organization_id: str
    email: str
    full_name: str
    role: Role
    is_active: bool
    auth_provider: str
    mfa_enabled: bool
    token_version: int = 1
    created_at: datetime

    model_config = {"from_attributes": True}


class UserUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=180)
    role: Optional[Role] = None
    is_active: Optional[bool] = None
    mfa_enabled: Optional[bool] = None


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1)
    new_password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserRead

