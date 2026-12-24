"""Pytest bootstrap: supply ephemeral in-memory secrets when .env is absent (e.g., CI)."""

import os
import secrets

from cryptography.fernet import Fernet

os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://unused:unused@localhost:5433/erp_test")
os.environ.setdefault(
    "MIGRATION_DATABASE_URL",
    "postgresql+asyncpg://unused:unused@localhost:5433/erp_test",
)
os.environ.setdefault("JWT_SECRET_KEY", secrets.token_urlsafe(64))
os.environ.setdefault("ENCRYPTION_MASTER_KEY", Fernet.generate_key().decode())
