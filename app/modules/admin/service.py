import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import (
    AuthenticationError,
    ConflictError,
    NotFoundError,
    TenantSuspendedError,
    ValidationAppError,
)
from app.core.module_registry import module_registry
from app.core.schema_validator import validate_json_schema_definition
from app.core.security import (
    create_access_token,
    generate_access_id,
    hash_password,
    verify_password,
)
from app.modules.admin.models import CustomFieldSchema, SuperAdmin, Tenant, TenantType
from app.modules.admin.repository import AdminRepository
from app.modules.admin.schemas import (
    CustomFieldSchemaUpsertRequest,
    TenantCreateRequest,
    TenantTypeCreateRequest,
)
from app.modules.iam.service import IAMService


class AdminService:
    """Public service contract for Super Admin platform operations."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._repo = AdminRepository(session)

    async def bootstrap_super_admin(
        self,
        *,
        email: str,
        full_name: str,
        password: str,
    ) -> SuperAdmin:
        existing = await self._repo.get_super_admin_by_email(email)
        if existing is not None:
            raise ConflictError("Super Admin with this email already exists.")
        admin = await self._repo.create_super_admin(
            email=email,
            full_name=full_name,
            password_hash=hash_password(password),
        )
        await self._session.commit()
        return admin

    async def authenticate_super_admin(self, *, email: str, password: str) -> str:
        admin = await self._repo.get_super_admin_by_email(email)
        if admin is None or not verify_password(password, admin.password_hash):
            raise AuthenticationError("Invalid super admin credentials.")
        if not admin.is_active:
            raise AuthenticationError("Super admin account is disabled.")
        return create_access_token(
            subject_id=admin.id,
            audience="super_admin",
            extra_claims={"is_super_admin": True},
        )

    async def get_active_super_admin(self, admin_id: uuid.UUID) -> SuperAdmin:
        admin = await self._repo.get_super_admin_by_id(admin_id)
        if admin is None or not admin.is_active:
            raise AuthenticationError("Super admin not found or inactive.")
        return admin

    async def create_tenant_type(self, payload: TenantTypeCreateRequest) -> TenantType:
        existing = await self._repo.get_tenant_type_by_code(payload.code)
        if existing is not None:
            raise ConflictError(f"Tenant type '{payload.code}' already exists.")

        for mod_code in payload.default_modules:
            if not module_registry.exists(mod_code):
                raise ValidationAppError(
                    f"Unknown module code '{mod_code}'.",
                    code="UNKNOWN_MODULE",
                )

        default_modules = sorted(set(payload.default_modules) | {"core_iam"})
        tt = await self._repo.create_tenant_type(
            code=payload.code,
            name=payload.name,
            description=payload.description,
            default_modules=default_modules,
            terminology=payload.terminology,
            default_roles=[r.model_dump() for r in payload.default_roles],
        )
        await self._session.commit()
        return tt

    async def list_tenant_types(self) -> list[TenantType]:
        return await self._repo.list_tenant_types()

    async def upsert_custom_field_schema(
        self,
        payload: CustomFieldSchemaUpsertRequest,
    ) -> CustomFieldSchema:
        if (payload.tenant_type_id is None) == (payload.tenant_id is None):
            raise ValidationAppError(
                "Specify exactly one of 'tenant_type_id' or 'tenant_id'.",
                code="INVALID_SCHEMA_SCOPE",
            )
        validate_json_schema_definition(payload.json_schema)

        if payload.tenant_type_id is not None:
            if await self._repo.get_tenant_type_by_id(payload.tenant_type_id) is None:
                raise NotFoundError("Tenant type not found.")
        if payload.tenant_id is not None:
            if await self._repo.get_tenant_by_id(payload.tenant_id) is None:
                raise NotFoundError("Tenant not found.")

        record = await self._repo.upsert_custom_field_schema(
            tenant_type_id=payload.tenant_type_id,
            tenant_id=payload.tenant_id,
            entity_type=payload.entity_type,
            json_schema=payload.json_schema,
        )
        await self._session.commit()
        return record

    async def provision_tenant(
        self,
        *,
        admin_id: uuid.UUID,
        payload: TenantCreateRequest,
    ) -> tuple[Tenant, uuid.UUID, str]:
        """Super Admin-only flow: create tenant, generate unique Access ID, seed IAM."""
        tenant_type = await self._repo.get_tenant_type_by_id(payload.tenant_type_id)
        if tenant_type is None or not tenant_type.is_active:
            raise NotFoundError("Tenant type not found or inactive.")

        requested_modules = (
            payload.enabled_modules
            if payload.enabled_modules is not None
            else list(tenant_type.default_modules)
        )
        for mod_code in requested_modules:
            if not module_registry.exists(mod_code):
                raise ValidationAppError(
                    f"Unknown module code '{mod_code}'.",
                    code="UNKNOWN_MODULE",
                )
        final_modules = sorted(set(requested_modules) | {"core_iam"})

        # Generate collision-free Organization Access ID
        access_id = generate_access_id(payload.access_id_prefix)
        for _ in range(5):
            if await self._repo.get_tenant_by_access_id(access_id) is None:
                break
            access_id = generate_access_id(payload.access_id_prefix)
        else:
            raise ConflictError("Could not generate a unique Organization Access ID.")

        tenant = await self._repo.create_tenant(
            access_id=access_id,
            name=payload.name,
            tenant_type_id=tenant_type.id,
            max_users=payload.max_users,
            max_locations=payload.max_locations,
            settings=payload.settings,
            created_by_admin_id=admin_id,
            module_codes=final_modules,
        )

        # Delegate tenant-scoped IAM bootstrap to IAMService (strict module boundary)
        iam_service = IAMService(self._session)
        org_admin = await iam_service.bootstrap_tenant_iam(
            tenant_id=tenant.id,
            admin_email=str(payload.org_admin.email),
            admin_full_name=payload.org_admin.full_name,
            admin_password=payload.org_admin.password,
            default_roles=tenant_type.default_roles,
            enabled_modules=frozenset(final_modules),
        )

        await self._session.commit()
        await self._session.refresh(tenant, attribute_names=["modules", "tenant_type"])
        return tenant, org_admin.id, org_admin.email

    async def list_tenants(self, *, limit: int = 50, offset: int = 0) -> list[Tenant]:
        return await self._repo.list_tenants(limit=limit, offset=offset)

    async def update_tenant_status(self, *, tenant_id: uuid.UUID, status: str) -> Tenant:
        tenant = await self._repo.get_tenant_by_id(tenant_id)
        if tenant is None:
            raise NotFoundError("Tenant not found.")
        tenant.status = status
        await self._session.commit()
        await self._session.refresh(tenant, attribute_names=["modules", "tenant_type"])
        return tenant

    async def get_active_tenant_by_access_id(self, access_id: str) -> Tenant:
        tenant = await self._repo.get_tenant_by_access_id(access_id)
        if tenant is None:
            raise AuthenticationError("Invalid organization access ID, email, or password.")
        if tenant.status != "active":
            raise TenantSuspendedError("This organization account is currently suspended.")
        return tenant

    async def get_active_tenant_by_id(self, tenant_id: uuid.UUID) -> Tenant:
        tenant = await self._repo.get_tenant_by_id(tenant_id)
        if tenant is None:
            raise AuthenticationError("Organization not found.")
        if tenant.status != "active":
            raise TenantSuspendedError("This organization account is currently suspended.")
        return tenant

    async def get_effective_field_schemas(
        self,
        *,
        tenant_id: uuid.UUID,
        tenant_type_id: uuid.UUID,
    ) -> dict[str, dict[str, Any]]:
        return await self._repo.get_effective_field_schemas(
            tenant_id=tenant_id,
            tenant_type_id=tenant_type_id,
        )
