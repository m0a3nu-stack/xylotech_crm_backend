import uuid

from fastapi import APIRouter, Depends, Query, status

from app.core.dependencies import TenantRequestContext, require_permission
from app.modules.iam.schemas import (
    RoleCreateRequest,
    RoleResponse,
    UserCreateRequest,
    UserListResponse,
    UserResponse,
)
from app.modules.iam.service import IAMService

router = APIRouter(prefix="/iam", tags=["Organization IAM (Users & Roles)"])


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreateRequest,
    ctx: TenantRequestContext = Depends(require_permission("users:write")),
) -> UserResponse:
    user = await IAMService(ctx.session).create_user(
        tenant_id=ctx.tenant.id,
        max_users=ctx.tenant.max_users,
        payload=payload,
    )
    return UserResponse.model_validate(user)


@router.get("/users", response_model=UserListResponse)
async def list_users(
    limit: int = Query(default=20, ge=1, le=100),
    cursor: str | None = Query(default=None),
    ctx: TenantRequestContext = Depends(require_permission("users:read")),
) -> UserListResponse:
    users, next_cursor = await IAMService(ctx.session).list_users(limit=limit, cursor=cursor)
    return UserListResponse(
        items=[UserResponse.model_validate(u) for u in users],
        next_cursor=next_cursor,
    )


@router.get("/users/{user_id}", response_model=UserResponse)
async def get_user(
    user_id: uuid.UUID,
    ctx: TenantRequestContext = Depends(require_permission("users:read")),
) -> UserResponse:
    user = await IAMService(ctx.session).get_user_or_404(user_id)
    return UserResponse.model_validate(user)


@router.post("/roles", response_model=RoleResponse, status_code=status.HTTP_201_CREATED)
async def create_role(
    payload: RoleCreateRequest,
    ctx: TenantRequestContext = Depends(require_permission("roles:write")),
) -> RoleResponse:
    role = await IAMService(ctx.session).create_role(
        tenant_id=ctx.tenant.id,
        payload=payload,
    )
    return RoleResponse.model_validate(role)


@router.get("/roles", response_model=list[RoleResponse])
async def list_roles(
    ctx: TenantRequestContext = Depends(require_permission("roles:read")),
) -> list[RoleResponse]:
    roles = await IAMService(ctx.session).list_roles()
    return [RoleResponse.model_validate(r) for r in roles]
