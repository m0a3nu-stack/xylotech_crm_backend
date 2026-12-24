import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select, tuple_, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.iam.models import RefreshToken, Role, User, UserRole


class IAMRepository:
    """Data-access layer for tenant-scoped IAM tables (enforced by PostgreSQL RLS)."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_user_by_id(self, user_id: uuid.UUID) -> User | None:
        result = await self._session.execute(select(User).where(User.id == user_id))
        return result.scalar_one_or_none()

    async def get_user_by_email(self, email: str) -> User | None:
        result = await self._session.execute(select(User).where(User.email == email.lower()))
        return result.scalar_one_or_none()

    async def count_users(self) -> int:
        result = await self._session.execute(select(func.count(User.id)))
        return int(result.scalar_one())

    async def list_users_keyset(
        self,
        *,
        limit: int = 20,
        cursor: tuple[datetime, uuid.UUID] | None = None,
    ) -> list[User]:
        stmt = select(User).order_by(User.created_at.desc(), User.id.desc()).limit(limit + 1)
        if cursor is not None:
            cursor_ts, cursor_id = cursor
            stmt = stmt.where(tuple_(User.created_at, User.id) < (cursor_ts, cursor_id))
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def create_user(
        self,
        *,
        tenant_id: uuid.UUID,
        email: str,
        full_name: str,
        password_hash: str,
        is_org_admin: bool = False,
    ) -> User:
        user = User(
            tenant_id=tenant_id,
            email=email.lower(),
            full_name=full_name,
            password_hash=password_hash,
            is_org_admin=is_org_admin,
        )
        self._session.add(user)
        await self._session.flush()
        return user

    async def assign_roles(
        self,
        *,
        tenant_id: uuid.UUID,
        user_id: uuid.UUID,
        role_ids: list[uuid.UUID],
    ) -> None:
        for role_id in role_ids:
            self._session.add(UserRole(tenant_id=tenant_id, user_id=user_id, role_id=role_id))
        await self._session.flush()

    async def get_role_by_name(self, name: str) -> Role | None:
        result = await self._session.execute(select(Role).where(Role.name == name))
        return result.scalar_one_or_none()

    async def get_roles_by_ids(self, role_ids: list[uuid.UUID]) -> list[Role]:
        if not role_ids:
            return []
        result = await self._session.execute(select(Role).where(Role.id.in_(role_ids)))
        return list(result.scalars().all())

    async def list_roles(self) -> list[Role]:
        result = await self._session.execute(select(Role).order_by(Role.name.asc()))
        return list(result.scalars().all())

    async def create_role(
        self,
        *,
        tenant_id: uuid.UUID,
        name: str,
        description: str | None,
        permissions: list[str],
        is_system: bool = False,
    ) -> Role:
        role = Role(
            tenant_id=tenant_id,
            name=name,
            description=description,
            permissions=sorted(set(permissions)),
            is_system=is_system,
        )
        self._session.add(role)
        await self._session.flush()
        return role

    async def create_refresh_token(
        self,
        *,
        tenant_id: uuid.UUID,
        user_id: uuid.UUID,
        family_id: uuid.UUID,
        token_hash: str,
        expires_at: datetime,
    ) -> RefreshToken:
        record = RefreshToken(
            tenant_id=tenant_id,
            user_id=user_id,
            family_id=family_id,
            token_hash=token_hash,
            expires_at=expires_at,
        )
        self._session.add(record)
        await self._session.flush()
        return record

    async def get_refresh_token_by_hash(self, token_hash: str) -> RefreshToken | None:
        result = await self._session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        )
        return result.scalar_one_or_none()

    async def revoke_refresh_token(self, token: RefreshToken) -> None:
        token.revoked_at = datetime.now(UTC)
        await self._session.flush()

    async def revoke_token_family(self, family_id: uuid.UUID) -> None:
        await self._session.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )
        await self._session.flush()
