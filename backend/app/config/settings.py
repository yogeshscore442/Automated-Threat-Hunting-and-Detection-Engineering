"""Application configuration loaded cleanly from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Runtime settings for ThreatHunt-X without hardcoded secrets or machine paths."""

    model_config = SettingsConfigDict(
        env_prefix="THREATHUNT_",
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "ThreatHunt-X"
    env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8001

    database_url: str = Field(
        default=f"sqlite:///{(BACKEND_DIR / 'data' / 'threathunt.db').as_posix()}"
    )
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    collector_enabled: bool = False
    collector_poll_seconds: int = 15
    collector_batch_limit: int = 200
    collector_channels: str = (
        "Microsoft-Windows-PowerShell/Operational,"
        "Security,"
        "Microsoft-Windows-Sysmon/Operational"
    )

    rules_dir: str = str(PROJECT_ROOT / "rules")
    datasets_dir: str = str(PROJECT_ROOT / "datasets")
    reports_dir: str = str(PROJECT_ROOT / "reports")

    max_upload_bytes: int = 25 * 1024 * 1024  # 25 MB safety limit

    splunk_enabled: bool = False
    splunk_url: str = ""
    splunk_token: str = ""

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def collector_channel_list(self) -> list[str]:
        return [ch.strip() for ch in self.collector_channels.split(",") if ch.strip()]

    @property
    def resolved_rules_dir(self) -> Path:
        p = Path(self.rules_dir)
        return p if p.is_absolute() else (BACKEND_DIR / p).resolve()

    @property
    def resolved_datasets_dir(self) -> Path:
        p = Path(self.datasets_dir)
        return p if p.is_absolute() else (BACKEND_DIR / p).resolve()

    @property
    def resolved_reports_dir(self) -> Path:
        p = Path(self.reports_dir)
        return p if p.is_absolute() else (BACKEND_DIR / p).resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    # Ensure SQLite parent directory and reports directory exist
    if settings.database_url.startswith("sqlite:///"):
        db_path = Path(settings.database_url.replace("sqlite:///", "", 1))
        if not db_path.is_absolute():
            db_path = (BACKEND_DIR / db_path).resolve()
        db_path.parent.mkdir(parents=True, exist_ok=True)
    settings.resolved_reports_dir.mkdir(parents=True, exist_ok=True)
    return settings
