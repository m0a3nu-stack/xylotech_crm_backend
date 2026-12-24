"""End-to-end Cross-Tenant Isolation & PostgreSQL Forced-RLS Integration Tests.

Requires a running PostgreSQL test database (see docker-compose.yml and .env.example).
Run migrations on `erp_test` first or start `docker compose up -d`.
"""

import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import get_settings
from app.core.database import get_db, set_tenant_context
from app.main import create_app
from app.modules.admin.service import AdminService


@pytest.mark.asyncio
async def test_full_cross_tenant_isolation_and_rls() -> None:
    test_db_secret = get_settings().test_database_url
    if test_db_secret is None:
        pytest.skip("TEST_DATABASE_URL is not configured in .env or environment.")

    engine = create_async_engine(test_db_secret.get_secret_value(), pool_pre_ping=True)
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await engine.dispose()
        pytest.skip(f"PostgreSQL test database not reachable at TEST_DATABASE_URL: {exc}")

    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )

    app = create_app()

    async def _override_get_db():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db

    # 1. Bootstrap a unique Super Admin for this test run
    admin_email = f"super-{uuid.uuid4().hex[:8]}@example.com"
    admin_password = "SuperAdmin#Secure123!"
    async with session_factory() as session:
        await AdminService(session).bootstrap_super_admin(
            email=admin_email,
            full_name="Platform Super Admin",
            password=admin_password,
        )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 2. Super Admin logs in
        resp = await client.post(
            "/api/v1/admin/auth/login",
            json={"email": admin_email, "password": admin_password},
        )
        assert resp.status_code == 200
        admin_headers = {"Authorization": f"Bearer {resp.json()['access_token']}"}

        # 3. Create two completely different dynamic tenant types (no hardcoded enum!)
        suffix = uuid.uuid4().hex[:6]
        tt_pharma = await client.post(
            "/api/v1/admin/tenant-types",
            headers=admin_headers,
            json={
                "code": f"pharmacy_{suffix}",
                "name": "Pharmacy",
                "default_modules": ["core_iam", "catalog", "inventory", "batch_expiry"],
                "terminology": {"party": "Patient", "item": "Medicine"},
                "default_roles": [{"name": "pharmacist", "permissions": ["catalog:read"]}],
            },
        )
        assert tt_pharma.status_code == 201
        pharma_type_id = tt_pharma.json()["id"]

        tt_auto = await client.post(
            "/api/v1/admin/tenant-types",
            headers=admin_headers,
            json={
                "code": f"auto_workshop_{suffix}",
                "name": "Auto Repair Workshop",
                "default_modules": ["core_iam", "catalog", "billing"],
                "terminology": {"party": "Vehicle Owner", "item": "Spare Part"},
            },
        )
        assert tt_auto.status_code == 201
        auto_type_id = tt_auto.json()["id"]

        # 4. Provision Tenant A (Pharmacy) & Tenant B (Auto Workshop)
        prov_a = await client.post(
            "/api/v1/admin/tenants",
            headers=admin_headers,
            json={
                "name": "Apex Pharmacy",
                "tenant_type_id": pharma_type_id,
                "access_id_prefix": "PHM",
                "org_admin": {
                    "email": "owner@apex-example.com",
                    "full_name": "Apex Owner",
                    "password": "TenantA#Password123",
                },
            },
        )
        assert prov_a.status_code == 201
        tenant_a = prov_a.json()["tenant"]

        prov_b = await client.post(
            "/api/v1/admin/tenants",
            headers=admin_headers,
            json={
                "name": "Turbo Auto Works",
                "tenant_type_id": auto_type_id,
                "access_id_prefix": "AUT",
                "org_admin": {
                    "email": "owner@turbo-example.com",
                    "full_name": "Turbo Owner",
                    "password": "TenantB#Password123",
                },
            },
        )
        assert prov_b.status_code == 201
        tenant_b = prov_b.json()["tenant"]

        # 5. Tenant A & Tenant B log in via their unique Access IDs
        login_a = await client.post(
            "/api/v1/auth/login",
            json={
                "access_id": tenant_a["access_id"],
                "email": "owner@apex-example.com",
                "password": "TenantA#Password123",
            },
        )
        assert login_a.status_code == 200
        tokens_a = login_a.json()
        headers_a = {"Authorization": f"Bearer {tokens_a['access_token']}"}

        login_b = await client.post(
            "/api/v1/auth/login",
            json={
                "access_id": tenant_b["access_id"],
                "email": "owner@turbo-example.com",
                "password": "TenantB#Password123",
            },
        )
        assert login_b.status_code == 200
        tokens_b = login_b.json()
        headers_b = {"Authorization": f"Bearer {tokens_b['access_token']}"}

        # 6. Verify Frontend Bootstrap Context (/me/context) returns industry-specific config
        ctx_a = await client.get("/api/v1/me/context", headers=headers_a)
        assert ctx_a.status_code == 200
        assert ctx_a.json()["tenant"]["terminology"]["party"] == "Patient"
        assert "batch_expiry" in ctx_a.json()["tenant"]["enabled_modules"]

        # 7. Tenant B creates a staff user
        staff_b = await client.post(
            "/api/v1/iam/users",
            headers=headers_b,
            json={
                "email": "mechanic@turbo-example.com",
                "full_name": "Lead Mechanic",
                "password": "Mechanic#Password123",
            },
        )
        assert staff_b.status_code == 201
        staff_b_id = staff_b.json()["id"]

        # 8. CRITICAL: Tenant A CANNOT see Tenant B's users in list OR by direct UUID
        list_a = await client.get("/api/v1/iam/users", headers=headers_a)
        assert list_a.status_code == 200
        emails_visible_to_a = {u["email"] for u in list_a.json()["items"]}
        assert "owner@apex-example.com" in emails_visible_to_a
        assert "owner@turbo-example.com" not in emails_visible_to_a
        assert "mechanic@turbo-example.com" not in emails_visible_to_a

        cross_fetch = await client.get(f"/api/v1/iam/users/{staff_b_id}", headers=headers_a)
        assert cross_fetch.status_code == 404

        # 9. CRITICAL: Tenant Org Admin CANNOT access Super Admin endpoints
        admin_attempt = await client.get("/api/v1/admin/tenants", headers=headers_a)
        assert admin_attempt.status_code in (401, 403)

        # 10. CRITICAL: Direct SQL under app_user with Tenant A RLS returns ZERO Tenant B rows
        async with session_factory() as raw_session:
            await set_tenant_context(raw_session, uuid.UUID(tenant_a["id"]))
            rows = (await raw_session.execute(text("SELECT tenant_id FROM users"))).fetchall()
            assert len(rows) >= 1
            assert all(str(r[0]) == tenant_a["id"] for r in rows)

        # 11. Refresh token rotation + reuse detection
        rot1 = await client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": tokens_a["refresh_token"]},
        )
        assert rot1.status_code == 200
        # Replaying old refresh token must fail with TOKEN_REUSE_DETECTED
        replay = await client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": tokens_a["refresh_token"]},
        )
        assert replay.status_code == 401
        assert replay.json()["error"]["code"] == "TOKEN_REUSE_DETECTED"

        # 12. Super Admin suspends Tenant B -> Tenant B immediately blocked
        suspend = await client.patch(
            f"/api/v1/admin/tenants/{tenant_b['id']}/status",
            headers=admin_headers,
            json={"status": "suspended"},
        )
        assert suspend.status_code == 200
        blocked = await client.get("/api/v1/iam/users", headers=headers_b)
        assert blocked.status_code == 403
        assert blocked.json()["error"]["code"] == "TENANT_SUSPENDED"

    await engine.dispose()
