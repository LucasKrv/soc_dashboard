"""Normalized data contracts for alerts and CISA KEV vulnerabilities."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Literal

AlertSource = Literal["Entra ID", "AWS", "Endpoint", "VPN/Firewall"]
AlertSeverity = Literal["Critical", "High", "Medium", "Low"]
AlertStatus = Literal["Open", "Investigating", "Resolved"]

VALID_SOURCES: tuple[str, ...] = ("Entra ID", "AWS", "Endpoint", "VPN/Firewall")
VALID_SEVERITIES: tuple[str, ...] = ("Critical", "High", "Medium", "Low")
VALID_STATUSES: tuple[str, ...] = ("Open", "Investigating", "Resolved")


@dataclass
class Alert:
    """Normalized SOC alert contract shared across all connectors."""

    id: str
    timestamp: str
    source: AlertSource
    severity: AlertSeverity
    title: str
    description: str
    asset: str
    status: AlertStatus = "Open"

    def __post_init__(self) -> None:
        if self.source not in VALID_SOURCES:
            raise ValueError(f"Invalid source '{self.source}'. Expected one of {VALID_SOURCES}.")
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity '{self.severity}'. Expected one of {VALID_SEVERITIES}."
            )
        if self.status not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{self.status}'. Expected one of {VALID_STATUSES}.")
        # Validate ISO-8601 timestamp format
        try:
            datetime.fromisoformat(self.timestamp.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 timestamp '{self.timestamp}'.") from exc

    def to_dict(self) -> dict[str, str]:
        """Convert the alert to a plain dictionary."""
        return asdict(self)


@dataclass
class CisaKevVulnerability:
    """Normalized CISA Known Exploited Vulnerability (KEV) entry."""

    cve_id: str
    vendor_project: str
    product: str
    vulnerability_name: str
    date_added: str
    short_description: str
    required_action: str
    due_date: str
    known_ransomware_campaign_use: str = "Unknown"
    notes: str = ""
    fetched_at: str = ""

    def __post_init__(self) -> None:
        if not self.fetched_at:
            self.fetched_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict[str, str]:
        """Convert the KEV entry to a plain dictionary."""
        return asdict(self)
