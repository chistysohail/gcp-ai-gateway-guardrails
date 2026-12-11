"""Runtime configuration for the Enterprise AI Gateway."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="",
        case_sensitive=False,
        extra="ignore",
    )

    gcp_project_id: str = ""
    gcp_region: str = "us-central1"
    bigquery_dataset: str = "ai_finops"
    bigquery_table: str = "gateway_usage_logs"
    bigquery_enabled: bool = True

    dlp_enabled: bool = True
    vertex_ai_enabled: bool = True
    vertex_ai_model: str = "gemini-2.0-flash"

    rate_limit_max_requests: int = 5
    rate_limit_window_seconds: int = 60

    log_level: str = "INFO"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
