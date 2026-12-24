import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import set_tenant_context
from app.core.exceptions import (
    AuthenticationError,
    ConflictError,
    NotFoundError,
    QuotaExceededError,
)
from app.core.module_registry import module_registry
from app.core.security import (
    generate_refresh_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.modules.iam.models import Role, User
from app.modules.iam.repository import IAMRepository
from app.modules.iam.schemas import RoleCreateRequest, UserCreateRequest


def resolve_user_permissions(user: User, enabled_modules: frozenset[str]) -> frozenset[str]:
    """Compute O(1)-lookup permission frozenset for a tenant user."""
    if user.is_org_admin:
        return module_registry.all_permissions_for_modules(enabled_modules)
    perms: set[str] = set()
    for role in user.roles:
        perms.update(role.permissions)
    return frozenset(perms)


def encode_cursor(ts: datetime, entity_id: uuid.UUID) -> str:
    return f"{ts.isoformat()}|{entity_id}"


def decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        ts_str, id_str = cursor.split("|", 1)
        return datetime.fromisoformat(ts_str), uuid.UUID(id_str)
    except ValueError as exc:
        raise NotFoundError("Invalid pagination cursor.", code="INVALID_CURSOR") from exc


class IAMService:
    """Public service contract for Tenant IAM (users, roles, refresh tokens)."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._repo = IAMRepository(session)

    async def bootstrap_tenant_iam(
        self,
        *,
        tenant_id: uuid.UUID,
        admin_email: str,
        admin_full_name: str,
        admin_password: str,
        default_roles: list[dict[str, Any]],
        enabled_modules: frozenset[str],
    ) -> User:
        """Called by Super Admin onboarding to seed roles & initial Org Admin inside RLS."""
        await set_tenant_context(self._session, tenant_id)

        all_perms = sorted(module_registry.all_permissions_for_modules(enabled_modules))
        org_admin_role = await self._repo.create_role(
            tenant_id=tenant_id,
            name="org_admin",
            description="Full organization administrator",
            permissions=all_perms,
            is_system=True,
        )

        # Seed any industry-template default roles (e.g., Pharmacist, Cashier, Receptionist)
        for role_def in default_roles:
            role_name = str(role_def.get("name", "")).strip()
            if not role_name or role_name == "org_admin":
                continue
            await self._repo.create_role(
                tenant_id=tenant_id,
                name=role_name,
                description=role_def.get("description"),
                permissions=list(role_def.get("permissions", [])),
                is_system=True,
            )

        user = await self._repo.create_user(
            tenant_id=tenant_id,
            email=admin_email,
            full_name=admin_full_name,
            password_hash=hash_password(admin_password),
            is_org_admin=True,
        )
        await self._repo.assign_roles(
            tenant_id=tenant_id,
            user_id=user.id,
            role_ids=[org_admin_role.id],
        )
        await self._session.refresh(user, attribute_names=["roles"])
        return user

    async def authenticate_user(self, *, email: str, password: str) -> User:
        user = await self._repo.get_user_by_email(email)
        if user is None or not verify_password(password, user.password_hash):
            raise AuthenticationError("Invalid organization access ID, email, or password.")
        if not user.is_active:
            raise AuthenticationError("User account is disabled.", code="USER_DISABLED")
        return user

    async def get_active_user(self, user_id: uuid.UUID) -> User:
        user = await self._repo.get_user_by_id(user_id)
        if user is None or not user.is_active:
            raise AuthenticationError("User not found or inactive.")
        return user

    async def create_user(
        self,
        *,
        tenant_id: uuid.UUID,
        max_users: int,
        payload: UserCreateRequest,
    ) -> User:
        current_count = await self._repo.count_users()
        if current_count >= max_users:
            raise QuotaExceededError(
                f"Organization user limit ({max_users}) reached. Contact platform support."
            )

        existing = await self._repo.get_user_by_email(str(payload.email))
        if existing is not None:
            raise ConflictError("A user with this email already exists in this organization.")

        if payload.role_ids:
            found_roles = await self._repo.get_roles_by_ids(payload.role_ids)
            if len(found_roles) != len(set(payload.role_ids)):
                raise NotFoundError("One or more specified roles do not exist.")

        user = await self._repo.create_user(
            tenant_id=tenant_id,
            email=str(payload.email),
            full_name=payload.full_name,
            password_hash=hash_password(payload.password),
            is_org_admin=payload.is_org_admin,
        )
        if payload.role_ids:
            await self._repo.assign_roles(
                tenant_id=tenant_id,
                user_id=user.id,
                role_ids=list(set(payload.role_ids)),
            )
        await self._session.refresh(user, attribute_names=["roles"])
        await self._session.commit()
        return user

    async def list_users(
        self,
        *,
        limit: int = 20,
        cursor: str | None = None,
    ) -> tuple[list[User], str | None]:
        decoded = decode_cursor(cursor) if cursor else None
        rows = await self._repo.list_users_keyset(limit=limit, cursor=decoded)
        next_cursor: str | None = None
        if len(rows) > limit:
            rows = rows[:limit]
            last = rows[-1]
            next_cursor = encode_cursor(last.created_at, last.id)
        return rows, next_cursor

    async def get_user_or_404(self, user_id: uuid.UUID) -> User:
        user = await self._repo.get_user_by_id(user_id)
        if user is None:
            raise NotFoundError("User not found.")
        return user

    async def create_role(self, *, tenant_id: uuid.UUID, payload: RoleCreateRequest) -> Role:
        existing = await self._repo.get_role_by_name(payload.name)
        if existing is not None:
            raise ConflictError("A role with this name already exists in this organization.")
        role = await self._repo.create_role(
            tenant_id=tenant_id,
            name=payload.name,
            description=payload.description,
            permissions=payload.permissions,
            is_system=False,
        )
        await self._session.commit()
        return role

    async def list_roles(self) -> list[Role]:
        return await self._repo.list_roles()

    async def issue_refresh_token(
        self,
        *,
        tenant_id: uuid.UUID,
        user_id: uuid.UUID,
        family_id: uuid.UUID | None = None,
    ) -> str:
        raw_token, token_digest = generate_refresh_token(tenant_id)
        expires_at = datetime.now(UTC) + timedelta(
            days=get_settings().jwt_refresh_token_expire_days
        )
        await self._repo.create_refresh_token(
            tenant_id=tenant_id,
            user_id=user_id,
            family_id=family_id or uuid.uuid4(),
            token_hash=token_digest,
            expires_at=expires_at,
        )
        return raw_token

    async def rotate_refresh_token(
        self,
        *,
        tenant_id: uuid.UUID,
        raw_refresh_token: str,
    ) -> tuple[User, str]:
        token_digest = hash_token(raw_refresh_token)
        stored = await self._repo.get_refresh_token_by_hash(token_digest)
        if stored is None:
            raise AuthenticationError("Invalid refresh token.")

        # Reuse detection: if a previously rotated/revoked token is replayed, revoke entire family
        if stored.revoked_at is not None:
            await self._repo.revoke_token_family(stored.family_id)
            await self._session.commit()
            raise AuthenticationError(
                "Refresh token reuse detected. Session revoked.",
                code="TOKEN_REUSE_DETECTED",
            )

        if stored.expires_at <= datetime.now(UTC):
            await self._repo.revoke_refresh_token(stored)
            await self._session.commit()
            raise AuthenticationError("Refresh token expired.", code="REFRESH_TOKEN_EXPIRED")

        user = await self.get_active_user(stored.user_id)
        await self._repo.revoke_refresh_token(stored)
        new_raw = await self.issue_refresh_token(
            tenant_id=tenant_id,
            user_id=user.id,
            family_id=stored.family_id,
        )
        await self._session.commit()
        return user, new_raw

    async def revoke_refresh_token(self, raw_refresh_token: str) -> None:
        stored = await self._repo.get_refresh_token_by_hash(hash_token(raw_refresh_token))
        if stored is not None and stored.revoked_at is None:
            await self._repo.revoke_token_family(stored.family_id)
            await self._session.commit()
