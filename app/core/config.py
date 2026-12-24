from functools import lru_cache
from typing import Annotated, Literal

from pydantic import SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    environment: Literal["development", "staging", "production", "test"] = "development"
    app_name: str = "Multi-Tenant SaaS ERP API"
    api_v1_prefix: str = "/api/v1"

    # Required secrets — MUST come from .env or runtime environment (never hardcoded)
    database_url: SecretStr
    migration_database_url: SecretStr
    test_database_url: SecretStr | None = None
    test_migration_database_url: SecretStr | None = None

    redis_url: SecretStr = SecretStr("redis://localhost:6379/0")

    # JWT settings
    jwt_secret_key: SecretStr
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 15
    jwt_refresh_token_expire_days: int = 14
    jwt_issuer: str = "erp-saas-backend"

    # Application-level field encryption key (Fernet 32-byte URL-safe base64)
    encryption_master_key: SecretStr

    # CORS whitelist (accepts comma-separated string or JSON list)
    allowed_origins: Annotated[list[str], NoDecode] = [
        "http://localhost:3000",
        "http://localhost:5173",
    ]

    # Rate limiting
    rate_limit_requests_per_minute: int = 120

    # Connection pool bounds
    db_pool_size: int = 10
    db_max_overflow: int = 20

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def parse_allowed_origins(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @model_validator(mode="after")
    def validate_secret_strength(self) -> "Settings":
        jwt_val = self.jwt_secret_key.get_secret_value()
        if len(jwt_val) < 32:
            raise ValueError("JWT_SECRET_KEY must be at least 32 characters long.")
        if self.environment in ("staging", "production"):
            lowered = jwt_val.lower()
            if "replace" in lowered or "change_me" in lowered:
                raise ValueError("Placeholder JWT_SECRET_KEY is forbidden in staging/production.")
            if "*" in self.allowed_origins:
                raise ValueError("Wildcard CORS '*' is forbidden in staging/production.")
        return self

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
