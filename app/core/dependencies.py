import uuid
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db, set_tenant_context
from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ModuleNotEnabledError,
)
from app.core.security import decode_access_token
from app.modules.admin.models import SuperAdmin, Tenant
from app.modules.admin.service import AdminService
from app.modules.iam.models import User
from app.modules.iam.service import IAMService, resolve_user_permissions

_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True, slots=True)
class TenantRequestContext:
    """Verified, RLS-bound request context for an authenticated tenant user."""

    tenant: Tenant
    user: User
    enabled_modules: frozenset[str]
    permissions: frozenset[str]
    session: AsyncSession


def _extract_bearer(credentials: HTTPAuthorizationCredentials | None) -> str:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Missing or invalid Authorization header.")
    return credentials.credentials


async def get_current_super_admin(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    session: AsyncSession = Depends(get_db),
) -> SuperAdmin:
    token = _extract_bearer(credentials)
    payload = decode_access_token(token, expected_audience="super_admin")
    if not payload.get("is_super_admin"):
        raise AuthorizationError("Super admin privileges required.")
    admin_id = uuid.UUID(payload["sub"])
    return await AdminService(session).get_active_super_admin(admin_id)


async def get_tenant_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    session: AsyncSession = Depends(get_db),
) -> TenantRequestContext:
    """Verify tenant JWT, confirm tenant is active, and activate PostgreSQL RLS."""
    token = _extract_bearer(credentials)
    payload = decode_access_token(token, expected_audience="tenant")

    raw_tid = payload.get("tid")
    if not raw_tid:
        raise AuthenticationError("Token is missing tenant context.")

    tenant_id = uuid.UUID(raw_tid)
    user_id = uuid.UUID(payload["sub"])

    tenant = await AdminService(session).get_active_tenant_by_id(tenant_id)
    enabled_modules = frozenset(m.module_code for m in tenant.modules if m.is_enabled)

    # CRITICAL: Activate transaction-local PostgreSQL RLS BEFORE any tenant table query
    await set_tenant_context(session, tenant.id)

    user = await IAMService(session).get_active_user(user_id)
    permissions = resolve_user_permissions(user, enabled_modules)

    return TenantRequestContext(
        tenant=tenant,
        user=user,
        enabled_modules=enabled_modules,
        permissions=permissions,
        session=session,
    )


def require_module(module_code: str) -> Callable[..., TenantRequestContext]:
    """O(1) frozenset module entitlement gate."""

    def _check(ctx: TenantRequestContext = Depends(get_tenant_context)) -> TenantRequestContext:
        if module_code not in ctx.enabled_modules:
            raise ModuleNotEnabledError(
                f"Module '{module_code}' is not enabled for this organization."
            )
        return ctx

    return _check


def require_permission(permission: str) -> Callable[..., TenantRequestContext]:
    """O(1) frozenset RBAC permission gate."""

    def _check(ctx: TenantRequestContext = Depends(get_tenant_context)) -> TenantRequestContext:
        if permission not in ctx.permissions:
            raise AuthorizationError(f"Missing required permission: '{permission}'.")
        return ctx

    return _check
