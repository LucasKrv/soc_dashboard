"""Configuration loader for SOC Threat Dashboard."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _parse_bool(value: str | None, default: bool = True) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Application settings loaded from environment variables."""

    demo_mode: bool
    database_path: Path
    cisa_kev_url: str
    cisa_request_timeout: int
    mock_alert_count: int
    # Future LIVE connector credentials (read-only)
    entra_tenant_id: str | None = None
    entra_client_id: str | None = None
    entra_client_secret: str | None = None
    aws_region: str | None = None
    aws_access_key_id: str | None = None
    aws_secret_access_key: str | None = None
    edr_api_url: str | None = None
    edr_api_key: str | None = None
    firewall_api_url: str | None = None
    firewall_api_key: str | None = None


def load_settings() -> Settings:
    """Build and return application settings."""
    raw_db_path = os.getenv("DATABASE_PATH", str(BASE_DIR / "data" / "soc_dashboard.db"))
    db_path = Path(raw_db_path)
    if not db_path.is_absolute():
        db_path = (BASE_DIR / db_path).resolve()

    return Settings(
        demo_mode=_parse_bool(os.getenv("DEMO_MODE"), default=True),
        database_path=db_path,
        cisa_kev_url=os.getenv(
            "CISA_KEV_URL",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        ),
        cisa_request_timeout=int(os.getenv("CISA_REQUEST_TIMEOUT", "15")),
        mock_alert_count=int(os.getenv("MOCK_ALERT_COUNT", "45")),
        entra_tenant_id=os.getenv("ENTRA_TENANT_ID"),
        entra_client_id=os.getenv("ENTRA_CLIENT_ID"),
        entra_client_secret=os.getenv("ENTRA_CLIENT_SECRET"),
        aws_region=os.getenv("AWS_REGION"),
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
        edr_api_url=os.getenv("EDR_API_URL"),
        edr_api_key=os.getenv("EDR_API_KEY"),
        firewall_api_url=os.getenv("FIREWALL_API_URL"),
        firewall_api_key=os.getenv("FIREWALL_API_KEY"),
    )


settings = load_settings()
