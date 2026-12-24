import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_super_admin
from app.core.module_registry import module_registry
from app.modules.admin.models import SuperAdmin
from app.modules.admin.schemas import (
    CustomFieldSchemaResponse,
    CustomFieldSchemaUpsertRequest,
    SuperAdminLoginRequest,
    SuperAdminTokenResponse,
    TenantCreateRequest,
    TenantProvisionResponse,
    TenantResponse,
    TenantStatusUpdateRequest,
    TenantTypeCreateRequest,
    TenantTypeResponse,
)
from app.modules.admin.service import AdminService

router = APIRouter(prefix="/admin", tags=["Super Admin (Platform)"])


@router.post("/auth/login", response_model=SuperAdminTokenResponse)
async def super_admin_login(
    payload: SuperAdminLoginRequest,
    session: AsyncSession = Depends(get_db),
) -> SuperAdminTokenResponse:
    token = await AdminService(session).authenticate_super_admin(
        email=str(payload.email),
        password=payload.password,
    )
    return SuperAdminTokenResponse(access_token=token)


@router.get("/modules")
async def list_registered_modules(
    _: SuperAdmin = Depends(get_current_super_admin),
) -> list[dict]:
    return [
        {
            "code": m.code,
            "name": m.name,
            "description": m.description,
            "permissions": sorted(m.permissions),
        }
        for m in module_registry.list_all()
    ]


@router.post(
    "/tenant-types",
    response_model=TenantTypeResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_tenant_type(
    payload: TenantTypeCreateRequest,
    _: SuperAdmin = Depends(get_current_super_admin),
    session: AsyncSession = Depends(get_db),
) -> TenantTypeResponse:
    tt = await AdminService(session).create_tenant_type(payload)
    return TenantTypeResponse.model_validate(tt)


@router.get("/tenant-types", response_model=list[TenantTypeResponse])
async def list_tenant_types(
    _: SuperAdmin = Depends(get_current_super_admin),
    session: AsyncSession = Depends(get_db),
) -> list[TenantTypeResponse]:
    items = await AdminService(session).list_tenant_types()
    return [TenantTypeResponse.model_validate(item) for item in items]


@router.put("/field-schemas", response_model=CustomFieldSchemaResponse)
async def upsert_custom_field_schema(
    payload: CustomFieldSchemaUpsertRequest,
    _: SuperAdmin = Depends(get_current_super_admin),
    session: AsyncSession = Depends(get_db),
) -> CustomFieldSchemaResponse:
    record = await AdminService(session).upsert_custom_field_schema(payload)
    return CustomFieldSchemaResponse.model_validate(record)


@router.post(
    "/tenants",
    response_model=TenantProvisionResponse,
    status_code=status.HTTP_201_CREATED,
)
async def provision_tenant(
    payload: TenantCreateRequest,
    admin: SuperAdmin = Depends(get_current_super_admin),
    session: AsyncSession = Depends(get_db),
) -> TenantProvisionResponse:
    tenant, org_admin_id, org_admin_email = await AdminService(session).provision_tenant(
        admin_id=admin.id,
        payload=payload,
    )
    return TenantProvisionResponse(
        tenant=TenantResponse.model_validate(tenant),
        org_admin_id=org_admin_id,
        org_admin_email=org_admin_email,
    )


@router.get("/tenants", response_model=list[TenantResponse])
async def list_tenants(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: SuperAdmin = Depends(get_current_super_admin),
    session: AsyncSession = Depends(get_db),
) -> list[TenantResponse]:
    tenants = await AdminService(session).list_tenants(limit=limit, offset=offset)
    return [TenantResponse.model_validate(t) for t in tenants]


@router.patch("/tenants/{tenant_id}/status", response_model=TenantResponse)
async def update_tenant_status(
    tenant_id: uuid.UUID,
    payload: TenantStatusUpdateRequest,
    _: SuperAdmin = Depends(get_current_super_admin),
    session: AsyncSession = Depends(get_db),
) -> TenantResponse:
    tenant = await AdminService(session).update_tenant_status(
        tenant_id=tenant_id,
        status=payload.status,
    )
    return TenantResponse.model_validate(tenant)
