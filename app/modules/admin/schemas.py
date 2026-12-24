import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class SuperAdminLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class SuperAdminTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105


class DefaultRoleTemplate(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    description: str | None = None
    permissions: list[str] = Field(default_factory=list)


class TenantTypeCreateRequest(BaseModel):
    code: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9_-]+$")
    name: str = Field(min_length=2, max_length=120)
    description: str | None = None
    default_modules: list[str] = Field(default_factory=lambda: ["core_iam"])
    terminology: dict[str, str] = Field(default_factory=dict)
    default_roles: list[DefaultRoleTemplate] = Field(default_factory=list)


class TenantTypeResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    code: str
    name: str
    description: str | None
    default_modules: list[str]
    terminology: dict[str, str]
    default_roles: list[dict[str, Any]]
    is_active: bool
    created_at: datetime


class CustomFieldSchemaUpsertRequest(BaseModel):
    tenant_type_id: uuid.UUID | None = None
    tenant_id: uuid.UUID | None = None
    entity_type: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9_]+$")
    json_schema: dict[str, Any]


class CustomFieldSchemaResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_type_id: uuid.UUID | None
    tenant_id: uuid.UUID | None
    entity_type: str
    json_schema: dict[str, Any]
    version: int
    updated_at: datetime


class InitialOrgAdminInput(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=10, max_length=128)


class TenantCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    tenant_type_id: uuid.UUID
    access_id_prefix: str = Field(default="ORG", min_length=2, max_length=6)
    enabled_modules: list[str] | None = None
    max_users: int = Field(default=25, ge=1, le=100000)
    max_locations: int = Field(default=5, ge=1, le=10000)
    settings: dict[str, Any] = Field(default_factory=dict)
    org_admin: InitialOrgAdminInput


class TenantStatusUpdateRequest(BaseModel):
    status: Literal["active", "suspended"]


class TenantModuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    module_code: str
    is_enabled: bool
    config: dict[str, Any]


class TenantResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    access_id: str
    name: str
    tenant_type_id: uuid.UUID
    status: str
    max_users: int
    max_locations: int
    settings: dict[str, Any]
    modules: list[TenantModuleResponse]
    created_at: datetime


class TenantProvisionResponse(BaseModel):
    tenant: TenantResponse
    org_admin_id: uuid.UUID
    org_admin_email: EmailStr
