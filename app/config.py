"""Application settings, read from environment variables (or a local .env file).

Secrets are never hard-coded: the app refuses to start without JWT_SECRET.
"""

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_SECRET_LENGTH = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Required: no default, so a missing secret is a startup error, not a silent weak key.
    jwt_secret: SecretStr
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "multi-tenant-erp-backend-demo"
    jwt_audience: str = "multi-tenant-erp-backend-demo-api"
    access_token_expire_minutes: int = Field(default=30, gt=0, le=24 * 60)

    database_url: str = "sqlite:///./demo.db"

    @field_validator("jwt_secret")
    @classmethod
    def secret_must_be_long(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < MIN_SECRET_LENGTH:
            raise ValueError(f"JWT_SECRET must be at least {MIN_SECRET_LENGTH} characters")
        return value

    @field_validator("jwt_algorithm")
    @classmethod
    def algorithm_must_be_hmac(cls, value: str) -> str:
        # Only allow the symmetric algorithms this demo is built for. Never "none".
        if value not in {"HS256", "HS384", "HS512"}:
            raise ValueError("JWT_ALGORITHM must be HS256, HS384 or HS512")
        return value
