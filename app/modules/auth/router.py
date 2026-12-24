from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import TenantRequestContext, get_tenant_context
from app.modules.auth.schemas import (
    FrontendBootstrapContextResponse,
    LogoutRequest,
    RefreshTokenRequest,
    TenantLoginRequest,
    TokenPairResponse,
)
from app.modules.auth.service import AuthService

router = APIRouter(tags=["Authentication & Context"])


@router.post("/auth/login", response_model=TokenPairResponse)
async def tenant_login(
    payload: TenantLoginRequest,
    session: AsyncSession = Depends(get_db),
) -> TokenPairResponse:
    return await AuthService(session).login(
        access_id=payload.access_id,
        email=str(payload.email),
        password=payload.password,
    )


@router.post("/auth/refresh", response_model=TokenPairResponse)
async def refresh_tokens(
    payload: RefreshTokenRequest,
    session: AsyncSession = Depends(get_db),
) -> TokenPairResponse:
    return await AuthService(session).refresh(raw_refresh_token=payload.refresh_token)


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    payload: LogoutRequest,
    session: AsyncSession = Depends(get_db),
) -> None:
    await AuthService(session).logout(raw_refresh_token=payload.refresh_token)


@router.get("/me/context", response_model=FrontendBootstrapContextResponse)
async def get_my_frontend_context(
    ctx: TenantRequestContext = Depends(get_tenant_context),
) -> FrontendBootstrapContextResponse:
    return await AuthService(ctx.session).build_frontend_context(
        tenant=ctx.tenant,
        user=ctx.user,
        enabled_modules=ctx.enabled_modules,
        permissions=ctx.permissions,
    )
