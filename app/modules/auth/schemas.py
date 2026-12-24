import uuid
from typing import Any

from pydantic import BaseModel, EmailStr, Field


class TenantLoginRequest(BaseModel):
    access_id: str = Field(
        min_length=3,
        max_length=32,
        description="Organization Access ID assigned by the Super Admin (e.g. ORG-7K9M-2P4X).",
    )
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class TokenPairResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=512)


class LogoutRequest(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=512)


class FrontendContextUser(BaseModel):
    id: uuid.UUID
    email: EmailStr
    full_name: str
    is_org_admin: bool
    permissions: list[str]


class FrontendContextTenant(BaseModel):
    id: uuid.UUID
    access_id: str
    name: str
    tenant_type_code: str
    tenant_type_name: str
    enabled_modules: list[str]
    terminology: dict[str, str]
    custom_field_schemas: dict[str, dict[str, Any]]


class FrontendBootstrapContextResponse(BaseModel):
    """Single bootstrap payload for the frontend team to render any industry UI dynamically."""

    user: FrontendContextUser
    tenant: FrontendContextTenant
