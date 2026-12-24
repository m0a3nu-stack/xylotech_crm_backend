from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import set_tenant_context
from app.core.security import create_access_token, parse_refresh_token_tenant_id
from app.modules.admin.service import AdminService
from app.modules.auth.schemas import (
    FrontendBootstrapContextResponse,
    FrontendContextTenant,
    FrontendContextUser,
    TokenPairResponse,
)
from app.modules.iam.service import IAMService


class AuthService:
    """Orchestrates tenant login, refresh token rotation, logout, and frontend context."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._admin_service = AdminService(session)
        self._iam_service = IAMService(session)

    async def login(
        self,
        *,
        access_id: str,
        email: str,
        password: str,
    ) -> TokenPairResponse:
        tenant = await self._admin_service.get_active_tenant_by_access_id(access_id)

        # Activate PostgreSQL RLS for this tenant before touching any user/token rows
        await set_tenant_context(self._session, tenant.id)

        user = await self._iam_service.authenticate_user(email=email, password=password)
        raw_refresh = await self._iam_service.issue_refresh_token(
            tenant_id=tenant.id,
            user_id=user.id,
        )
        await self._session.commit()

        access_token = create_access_token(
            subject_id=user.id,
            audience="tenant",
            tenant_id=tenant.id,
        )
        return TokenPairResponse(access_token=access_token, refresh_token=raw_refresh)

    async def refresh(self, *, raw_refresh_token: str) -> TokenPairResponse:
        tenant_id = parse_refresh_token_tenant_id(raw_refresh_token)
        tenant = await self._admin_service.get_active_tenant_by_id(tenant_id)

        # Activate PostgreSQL RLS before reading/rotating refresh tokens
        await set_tenant_context(self._session, tenant.id)

        user, new_raw_refresh = await self._iam_service.rotate_refresh_token(
            tenant_id=tenant.id,
            raw_refresh_token=raw_refresh_token,
        )
        access_token = create_access_token(
            subject_id=user.id,
            audience="tenant",
            tenant_id=tenant.id,
        )
        return TokenPairResponse(access_token=access_token, refresh_token=new_raw_refresh)

    async def logout(self, *, raw_refresh_token: str) -> None:
        tenant_id = parse_refresh_token_tenant_id(raw_refresh_token)
        await set_tenant_context(self._session, tenant_id)
        await self._iam_service.revoke_refresh_token(raw_refresh_token)

    async def build_frontend_context(
        self,
        *,
        tenant,
        user,
        enabled_modules: frozenset[str],
        permissions: frozenset[str],
    ) -> FrontendBootstrapContextResponse:
        field_schemas = await self._admin_service.get_effective_field_schemas(
            tenant_id=tenant.id,
            tenant_type_id=tenant.tenant_type_id,
        )
        return FrontendBootstrapContextResponse(
            user=FrontendContextUser(
                id=user.id,
                email=user.email,
                full_name=user.full_name,
                is_org_admin=user.is_org_admin,
                permissions=sorted(permissions),
            ),
            tenant=FrontendContextTenant(
                id=tenant.id,
                access_id=tenant.access_id,
                name=tenant.name,
                tenant_type_code=tenant.tenant_type.code,
                tenant_type_name=tenant.tenant_type.name,
                enabled_modules=sorted(enabled_modules),
                terminology=tenant.tenant_type.terminology,
                custom_field_schemas=field_schemas,
            ),
        )
