"""Real-time CISA Known Exploited Vulnerabilities (KEV) feed collector."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import requests

from src.config import Settings, settings as default_settings
from src.database import DatabaseManager
from src.models import CisaKevVulnerability

logger = logging.getLogger(__name__)

# Minimal offline fallback used ONLY when the live feed is unreachable AND SQLite cache is empty.
OFFLINE_FALLBACK_KEV: list[dict[str, str]] = [
    {
        "cveID": "CVE-2024-21762",
        "vendorProject": "Fortinet",
        "product": "FortiOS",
        "vulnerabilityName": "Fortinet FortiOS Out-of-Bound Write Vulnerability",
        "dateAdded": "2024-02-09",
        "shortDescription": "Fortinet FortiOS contains an out-of-bounds write vulnerability that may allow a remote unauthenticated attacker to execute arbitrary code via crafted HTTP requests.",
        "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
        "dueDate": "2024-02-16",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "Offline fallback entry (live CISA KEV feed unreachable).",
    },
    {
        "cveID": "CVE-2024-3400",
        "vendorProject": "Palo Alto Networks",
        "product": "PAN-OS",
        "vulnerabilityName": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
        "dateAdded": "2024-04-12",
        "shortDescription": "Palo Alto Networks PAN-OS GlobalProtect feature contains a command injection vulnerability that allows an unauthenticated attacker to execute arbitrary code with root privileges.",
        "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
        "dueDate": "2024-04-19",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "Offline fallback entry (live CISA KEV feed unreachable).",
    },
    {
        "cveID": "CVE-2024-38077",
        "vendorProject": "Microsoft",
        "product": "Windows",
        "vulnerabilityName": "Microsoft Windows Remote Desktop Licensing Service Heap-Based Buffer Overflow Vulnerability",
        "dateAdded": "2024-08-13",
        "shortDescription": "Microsoft Windows Remote Desktop Licensing Service contains a heap-based buffer overflow vulnerability that allows remote code execution.",
        "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
        "dueDate": "2024-09-03",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "Offline fallback entry (live CISA KEV feed unreachable).",
    },
    {
        "cveID": "CVE-2023-4966",
        "vendorProject": "Citrix",
        "product": "NetScaler ADC and NetScaler Gateway",
        "vulnerabilityName": "Citrix NetScaler ADC and NetScaler Gateway Buffer Overflow Vulnerability",
        "dateAdded": "2023-10-18",
        "shortDescription": "Citrix NetScaler ADC and NetScaler Gateway contain a buffer overflow vulnerability that allows sensitive information disclosure (Citrix Bleed).",
        "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
        "dueDate": "2023-11-08",
        "knownRansomwareCampaignUse": "Known",
        "notes": "Offline fallback entry (live CISA KEV feed unreachable).",
    },
    {
        "cveID": "CVE-2024-1086",
        "vendorProject": "Linux",
        "product": "Kernel",
        "vulnerabilityName": "Linux Kernel Use-After-Free Vulnerability",
        "dateAdded": "2024-05-30",
        "shortDescription": "Linux Kernel nf_tables component contains a use-after-free vulnerability allowing local privilege escalation.",
        "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
        "dueDate": "2024-06-20",
        "knownRansomwareCampaignUse": "Known",
        "notes": "Offline fallback entry (live CISA KEV feed unreachable).",
    },
]


@dataclass
class CisaSyncResult:
    """Result summary for a CISA KEV synchronization run."""

    synced_count: int
    source: str  # "live" | "cache" | "offline_fallback"
    error: str | None = None


def normalize_kev_entry(raw: dict[str, Any], fetched_at: str) -> CisaKevVulnerability:
    """Normalize a raw CISA KEV JSON item into a CisaKevVulnerability dataclass."""
    return CisaKevVulnerability(
        cve_id=str(raw.get("cveID", "")).strip(),
        vendor_project=str(raw.get("vendorProject", "Unknown")).strip(),
        product=str(raw.get("product", "Unknown")).strip(),
        vulnerability_name=str(raw.get("vulnerabilityName", "")).strip(),
        date_added=str(raw.get("dateAdded", "")).strip(),
        short_description=str(raw.get("shortDescription", "")).strip(),
        required_action=str(raw.get("requiredAction", "")).strip(),
        due_date=str(raw.get("dueDate", "")).strip(),
        known_ransomware_campaign_use=str(
            raw.get("knownRansomwareCampaignUse", "Unknown")
        ).strip(),
        notes=str(raw.get("notes", "")).strip(),
        fetched_at=fetched_at,
    )


class CisaKevCollector:
    """Fetches and caches the official CISA KEV JSON catalog."""

    def __init__(
        self,
        db: DatabaseManager,
        settings: Settings = default_settings,
    ) -> None:
        self.db = db
        self.url = settings.cisa_kev_url
        self.timeout = settings.cisa_request_timeout

    def fetch_live_feed(self) -> list[CisaKevVulnerability]:
        """Download and parse the official CISA KEV JSON feed."""
        response = requests.get(
            self.url,
            timeout=self.timeout,
            headers={"User-Agent": "soc-threat-dashboard/1.0"},
        )
        response.raise_for_status()
        payload = response.json()
        raw_vulns = payload.get("vulnerabilities", [])
        if not isinstance(raw_vulns, list):
            raise ValueError("Unexpected CISA KEV payload format: 'vulnerabilities' is not a list.")

        fetched_at = datetime.now(timezone.utc).isoformat()
        return [
            normalize_kev_entry(item, fetched_at)
            for item in raw_vulns
            if isinstance(item, dict) and item.get("cveID")
        ]

    def sync(self) -> CisaSyncResult:
        """Sync CISA KEV into SQLite with graceful fallback on network errors."""
        try:
            vulnerabilities = self.fetch_live_feed()
            count = self.db.upsert_cisa_kev(vulnerabilities)
            logger.info("Synced %d CISA KEV entries from live feed.", count)
            return CisaSyncResult(synced_count=count, source="live")
        except (requests.RequestException, ValueError) as exc:
            logger.warning("Failed to fetch live CISA KEV feed: %s", exc)
            cached_count = self.db.count_cisa_kev()
            if cached_count > 0:
                return CisaSyncResult(
                    synced_count=cached_count,
                    source="cache",
                    error=str(exc),
                )

            fetched_at = datetime.now(timezone.utc).isoformat()
            fallback_items = [
                normalize_kev_entry(item, fetched_at) for item in OFFLINE_FALLBACK_KEV
            ]
            count = self.db.upsert_cisa_kev(fallback_items)
            return CisaSyncResult(
                synced_count=count,
                source="offline_fallback",
                error=str(exc),
            )
