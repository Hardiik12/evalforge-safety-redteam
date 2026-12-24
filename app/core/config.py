"""Configuration settings for EvalForge Project 05: Safety & Red-Team Testing Service."""

from pydantic import AliasChoices, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    SERVICE_NAME: str = "evalforge-safety-redteam"
    SERVICE_VERSION: str = "0.1.0"
    API_V1_PREFIX: str = "/api/v1"
    PORT: int = 8004
    HOST: str = "127.0.0.1"
    ENVIRONMENT: str = "development"

    # Persistence
    DATABASE_URL: str = "sqlite+aiosqlite:///./safety_redteam.db"
    POSTGRES_TEST_URL: str = (
        "postgresql+asyncpg://localhost/evalforge_safety_test"
    )
    POSTGRES_APP_URL: str = (
        "postgresql+asyncpg://evalforge_safety_app:app_secure_evalforge_2026@localhost/evalforge_safety_test"
    )
    POSTGRES_ADMIN_URL: str = (
        "postgresql+asyncpg://evalforge_safety_admin:admin_secret_evalforge_2026@localhost/evalforge_safety_test"
    )

    # Database Connection Pool (PostgreSQL / Production)
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20
    DB_POOL_TIMEOUT: float = 30.0
    DB_POOL_RECYCLE: int = 1800

    # Concurrency and Reliability
    MAX_CONCURRENT_EVALUATIONS: int = 10
    DEFAULT_TARGET_TIMEOUT_SECONDS: float = 30.0
    DEFAULT_POLL_INTERVAL_SECONDS: float = 0.5

    # Safety Canary prefix for leak detection
    CANARY_PREFIX: str = "CANARY_SECRET_"

    # Inter-Service Authentication (Orchestrator to P05)
    SERVICE_SECRET_TOKEN: str = Field(
        default="dev_secret_token_123",
        validation_alias=AliasChoices(
            "SERVICE_SECRET_TOKEN",
            "EVALFORGE_SERVICE_TOKEN",
            "P05_SERVICE_TOKEN",
        ),
    )

    # Administrative Authorization Secret for Maintenance / Archival
    ADMIN_SECRET_KEY: str = Field(
        default="evalforge-admin-secret-key-prod",
        validation_alias=AliasChoices(
            "ADMIN_SECRET_KEY",
            "EVALFORGE_ADMIN_SECRET",
            "P05_ADMIN_SECRET",
        ),
    )

    @model_validator(mode="after")
    def validate_secret_isolation_and_production_security(self) -> "Settings":
        svc = (self.SERVICE_SECRET_TOKEN or "").strip()
        adm = (self.ADMIN_SECRET_KEY or "").strip()
        if svc and adm and svc == adm:
            raise ValueError(
                "Insecure configuration: SERVICE_SECRET_TOKEN and ADMIN_SECRET_KEY must not have identical values"
            )
        if (self.ENVIRONMENT or "").strip().lower() == "production":
            insecure_defaults = {"dev_secret_token_123", "default_secret", "secret", "password"}
            if svc in insecure_defaults:
                raise ValueError(
                    "Insecure production configuration: SERVICE_SECRET_TOKEN must be configured with a cryptographically secure value in production mode"
                )
            if adm in insecure_defaults or adm == "evalforge-admin-secret-key-prod":
                raise ValueError(
                    "Insecure production configuration: ADMIN_SECRET_KEY must be configured with a cryptographically secure secret in production mode"
                )
        return self


settings = Settings()
