"""Application configuration for VEILTRACE backend."""

from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports_output"


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR.parent / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "VEILTRACE"
    app_version: str = "1.0.0"
    app_env: str = "development"
    log_level: str = "INFO"

    database_url: str = f"sqlite:///{(DATA_DIR / 'veiltrace.db').as_posix()}"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Privacy & retention defaults
    default_store_raw_email: bool = False
    default_retention_days: int = 30
    max_email_upload_bytes: int = 5 * 1024 * 1024  # 5 MB

    # Controlled network & SSRF guardrails
    allow_active_url_redirect_trace: bool = True
    http_fetch_timeout_seconds: float = 5.0
    http_max_redirects: int = 5
    http_max_response_bytes: int = 262144  # 256 KB

    # Risk aggregation weights (configurable via settings API)
    risk_weight_ml: float = 0.45
    risk_weight_heuristic: float = 0.40
    risk_weight_reputation: float = 0.15

    # Optional external API keys (never logged or returned verbatim)
    virustotal_api_key: str = ""
    urlhaus_auth_key: str = ""
    abuseipdb_api_key: str = ""

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
