"""THREATNEX application configuration.

Configuration is loaded from environment variables (and an optional `.env` file)
using Pydantic Settings. No secrets are stored in source code; real values must
be provided via `.env` (git-ignored) or the environment at runtime.
"""

from functools import lru_cache

from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings.

    All fields are read from environment variables. `model_config` points at the
    `.env` file located at the repository root (one level above `backend/`).
    """

    app_name: str = Field(default="threatnex", description="Application name")
    app_env: str = Field(default="development", description="Deployment environment")
    debug: bool = Field(default=False, description="Debug mode")
    log_level: str = Field(default="INFO", description="Structured log level")

    api_host: str = Field(default="0.0.0.0", description="API bind host")
    api_port: int = Field(default=8000, description="API bind port")

    postgres_server: str = Field(default="localhost", description="PostgreSQL host")
    postgres_port: int = Field(default=5432, description="PostgreSQL port")
    postgres_user: str = Field(default="threatnex", description="PostgreSQL user")
    postgres_password: str = Field(default="", description="PostgreSQL password")
    postgres_db: str = Field(default="threatnex", description="PostgreSQL database")

    @property
    def database_url(self) -> str:
        """Build the SQLAlchemy database URL from component settings."""
        return (
            f"postgresql+psycopg2://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_server}:{self.postgres_port}/{self.postgres_db}"
        )

    agent_token_secret: str = Field(
        default="changeme_agent_token_secret",
        description="Secret for endpoint agent token validation",
    )
    agent_enrollment_secret: str = Field(
        default="changeme_enrollment_secret",
        description="Shared secret for endpoint agent enrollment (rotate in production)",
    )

    aws_default_region: str = Field(default="us-east-1", description="Default AWS region")
    aws_access_key_id: str = Field(default="", description="AWS access key id (read-only)")
    aws_secret_access_key: str = Field(default="", description="AWS secret access key (read-only)")

    virustotal_enabled: bool = Field(default=False, description="Enable optional VirusTotal enrichment")
    virustotal_api_key: str = Field(default="", description="VirusTotal API key")

    model_config = {
        "env_file": str(Path(__file__).resolve().parent.parent.parent / ".env"),
        "env_file_encoding": "utf-8",
        "case_sensitive": False,
        "extra": "ignore",
    }


@lru_cache
def get_settings() -> Settings:
    """Return a cached settings instance."""
    return Settings()


settings = get_settings()
