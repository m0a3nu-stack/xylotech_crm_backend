# Multi-Tenant SaaS ERP Backend (FastAPI + PostgreSQL RLS)

A secure, industry-agnostic, modular-monolith SaaS ERP backend built with **FastAPI**, **SQLAlchemy 2.0 (async)**, and **PostgreSQL Forced Row-Level Security (RLS)**.

## Architecture Highlights
- **Zero Cross-Tenant Data Leakage**: Every tenant-scoped table enforces `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` under a least-privilege `app_user` (`NOBYPASSRLS`) role, with transaction-local `set_config('app.current_tenant_id', :tid, true)`.
- **Super Admin-Only Provisioning**: Only platform Super Admins can define dynamic `tenant_types`, configure JSON Schema `custom_field_schemas`, create organizations, generate Organization Access IDs, and suspend/activate tenants.
- **Infinitely Expandable**: No hardcoded industry enums. New tenant types, terminology overrides, custom fields, and modules are data-driven and pluggable.
- **Frontend-Ready**: Interactive Swagger UI (`/docs`), OpenAPI 3.1 (`/openapi.json`), uniform error envelopes, and `GET /api/v1/me/context` for dynamic UI rendering.

## Quick Start (Local Development)

1. **Copy environment template**:
   ```bash
   cp .env.example .env
   ```
2. **Start PostgreSQL 16 + Redis via Docker Compose**:
   ```bash
   docker compose up -d
   ```
3. **Install dependencies with `uv`**:
   ```bash
   uv sync --extra dev
   ```
4. **Run Alembic migrations (applies schema + Forced RLS policies)**:
   ```bash
   uv run alembic upgrade head
   ```
5. **Bootstrap the first Super Admin (CLI only — never a public HTTP endpoint)**:
   ```bash
   uv run python -m app.cli create-super-admin
   ```
6. **Start the FastAPI server**:
   ```bash
   uv run uvicorn app.main:app --reload
   ```
   Open `http://localhost:8000/docs` for Swagger UI (share `/openapi.json` with the frontend team for TypeScript client generation).

## Running Tests
```bash
uv run pytest -v
```
