import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.admin.models import (
    CustomFieldSchema,
    SuperAdmin,
    Tenant,
    TenantModule,
    TenantType,
)


class AdminRepository:
    """Data-access layer for platform-level Super Admin tables."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_super_admin_by_email(self, email: str) -> SuperAdmin | None:
        result = await self._session.execute(
            select(SuperAdmin).where(SuperAdmin.email == email.lower())
        )
        return result.scalar_one_or_none()

    async def get_super_admin_by_id(self, admin_id: uuid.UUID) -> SuperAdmin | None:
        result = await self._session.execute(select(SuperAdmin).where(SuperAdmin.id == admin_id))
        return result.scalar_one_or_none()

    async def create_super_admin(
        self,
        *,
        email: str,
        full_name: str,
        password_hash: str,
    ) -> SuperAdmin:
        admin = SuperAdmin(
            email=email.lower(),
            full_name=full_name,
            password_hash=password_hash,
        )
        self._session.add(admin)
        await self._session.flush()
        return admin

    async def get_tenant_type_by_id(self, tenant_type_id: uuid.UUID) -> TenantType | None:
        result = await self._session.execute(
            select(TenantType).where(TenantType.id == tenant_type_id)
        )
        return result.scalar_one_or_none()

    async def get_tenant_type_by_code(self, code: str) -> TenantType | None:
        result = await self._session.execute(
            select(TenantType).where(TenantType.code == code.lower())
        )
        return result.scalar_one_or_none()

    async def list_tenant_types(self) -> list[TenantType]:
        result = await self._session.execute(select(TenantType).order_by(TenantType.name.asc()))
        return list(result.scalars().all())

    async def create_tenant_type(
        self,
        *,
        code: str,
        name: str,
        description: str | None,
        default_modules: list[str],
        terminology: dict[str, str],
        default_roles: list[dict[str, Any]],
    ) -> TenantType:
        tt = TenantType(
            code=code.lower(),
            name=name,
            description=description,
            default_modules=default_modules,
            terminology=terminology,
            default_roles=default_roles,
        )
        self._session.add(tt)
        await self._session.flush()
        return tt

    async def get_tenant_by_id(self, tenant_id: uuid.UUID) -> Tenant | None:
        result = await self._session.execute(select(Tenant).where(Tenant.id == tenant_id))
        return result.scalar_one_or_none()

    async def get_tenant_by_access_id(self, access_id: str) -> Tenant | None:
        result = await self._session.execute(
            select(Tenant).where(Tenant.access_id == access_id.strip().upper())
        )
        return result.scalar_one_or_none()

    async def list_tenants(self, *, limit: int = 50, offset: int = 0) -> list[Tenant]:
        result = await self._session.execute(
            select(Tenant).order_by(Tenant.created_at.desc()).limit(limit).offset(offset)
        )
        return list(result.scalars().all())

    async def create_tenant(
        self,
        *,
        access_id: str,
        name: str,
        tenant_type_id: uuid.UUID,
        max_users: int,
        max_locations: int,
        settings: dict[str, Any],
        created_by_admin_id: uuid.UUID,
        module_codes: list[str],
    ) -> Tenant:
        tenant = Tenant(
            access_id=access_id.upper(),
            name=name,
            tenant_type_id=tenant_type_id,
            status="active",
            max_users=max_users,
            max_locations=max_locations,
            settings=settings,
            created_by_admin_id=created_by_admin_id,
        )
        self._session.add(tenant)
        await self._session.flush()

        for code in sorted(set(module_codes)):
            self._session.add(
                TenantModule(
                    tenant_id=tenant.id,
                    module_code=code,
                    is_enabled=True,
                )
            )
        await self._session.flush()
        await self._session.refresh(tenant, attribute_names=["modules", "tenant_type"])
        return tenant

    async def upsert_custom_field_schema(
        self,
        *,
        tenant_type_id: uuid.UUID | None,
        tenant_id: uuid.UUID | None,
        entity_type: str,
        json_schema: dict[str, Any],
    ) -> CustomFieldSchema:
        stmt = select(CustomFieldSchema).where(
            CustomFieldSchema.tenant_type_id == tenant_type_id,
            CustomFieldSchema.tenant_id == tenant_id,
            CustomFieldSchema.entity_type == entity_type,
        )
        result = await self._session.execute(stmt)
        existing = result.scalar_one_or_none()
        if existing is not None:
            existing.json_schema = json_schema
            existing.version += 1
            await self._session.flush()
            return existing

        record = CustomFieldSchema(
            tenant_type_id=tenant_type_id,
            tenant_id=tenant_id,
            entity_type=entity_type,
            json_schema=json_schema,
            version=1,
        )
        self._session.add(record)
        await self._session.flush()
        return record

    async def get_effective_field_schemas(
        self,
        *,
        tenant_id: uuid.UUID,
        tenant_type_id: uuid.UUID,
    ) -> dict[str, dict[str, Any]]:
        """Merge tenant_type schemas with per-tenant overrides (tenant override wins)."""
        result = await self._session.execute(
            select(CustomFieldSchema).where(
                (CustomFieldSchema.tenant_type_id == tenant_type_id)
                | (CustomFieldSchema.tenant_id == tenant_id)
            )
        )
        schemas_by_entity: dict[str, dict[str, Any]] = {}
        rows = list(result.scalars().all())

        # Apply tenant_type defaults first, then per-tenant overrides
        for row in rows:
            if row.tenant_id is None:
                schemas_by_entity[row.entity_type] = row.json_schema
        for row in rows:
            if row.tenant_id == tenant_id:
                schemas_by_entity[row.entity_type] = row.json_schema
        return schemas_by_entity
