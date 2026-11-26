"""Adapter Pattern orchestrator switching between DEMO_MODE and LIVE connectors."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass

from src.collectors.cisa_kev import CisaKevCollector, CisaSyncResult
from src.collectors.mock_generator import generate_mock_alerts
from src.config import Settings, settings as default_settings
from src.database import DatabaseManager
from src.models import Alert

logger = logging.getLogger(__name__)


class BaseAlertCollector(ABC):
    """Abstract base class for all SOC alert source adapters."""

    source_name: str = "Unknown"

    @abstractmethod
    def is_configured(self) -> bool:
        """Return True if required credentials/settings are present."""

    @abstractmethod
    def collect(self) -> list[Alert]:
        """Collect and return normalized Alert objects."""


class MockAlertCollector(BaseAlertCollector):
    """Demo adapter that generates realistic synthetic SOC alerts."""

    source_name = "Demo Simulator"

    def __init__(self, count: int = 45, seed: int | None = 42) -> None:
        self.count = count
        self.seed = seed

    def is_configured(self) -> bool:
        return True

    def collect(self) -> list[Alert]:
        return generate_mock_alerts(count=self.count, seed=self.seed)


class EntraIDCollector(BaseAlertCollector):
    """Modular stub for Microsoft Entra ID / Graph Security API (LIVE mode)."""

    source_name = "Entra ID"

    def __init__(self, settings: Settings) -> None:
        self.tenant_id = settings.entra_tenant_id
        self.client_id = settings.entra_client_id
        self.client_secret = settings.entra_client_secret

    def is_configured(self) -> bool:
        return bool(self.tenant_id and self.client_id and self.client_secret)

    def collect(self) -> list[Alert]:
        if not self.is_configured():
            logger.info("EntraIDCollector skipped: missing ENTRA_* credentials in .env.")
            return []
        # Future implementation: query Microsoft Graph `/security/alerts_v2`
        # and normalize each alert into the `Alert` contract.
        logger.info("EntraIDCollector stub invoked (ready for Graph API integration).")
        return []


class AWSCollector(BaseAlertCollector):
    """Modular stub for AWS GuardDuty / Security Hub API (LIVE mode)."""

    source_name = "AWS"

    def __init__(self, settings: Settings) -> None:
        self.region = settings.aws_region
        self.access_key = settings.aws_access_key_id
        self.secret_key = settings.aws_secret_access_key

    def is_configured(self) -> bool:
        return bool(self.region and self.access_key and self.secret_key)

    def collect(self) -> list[Alert]:
        if not self.is_configured():
            logger.info("AWSCollector skipped: missing AWS_* credentials in .env.")
            return []
        # Future implementation: use boto3 SecurityHub / GuardDuty client
        # and normalize findings into the `Alert` contract.
        logger.info("AWSCollector stub invoked (ready for boto3 integration).")
        return []


class EndpointCollector(BaseAlertCollector):
    """Modular stub for EDR / Antivirus REST API (LIVE mode)."""

    source_name = "Endpoint"

    def __init__(self, settings: Settings) -> None:
        self.api_url = settings.edr_api_url
        self.api_key = settings.edr_api_key

    def is_configured(self) -> bool:
        return bool(self.api_url and self.api_key)

    def collect(self) -> list[Alert]:
        if not self.is_configured():
            logger.info("EndpointCollector skipped: missing EDR_* credentials in .env.")
            return []
        # Future implementation: query EDR alerts endpoint and normalize into `Alert`.
        logger.info("EndpointCollector stub invoked (ready for EDR API integration).")
        return []


class VPNFirewallCollector(BaseAlertCollector):
    """Modular stub for VPN / Firewall SIEM or Syslog API (LIVE mode)."""

    source_name = "VPN/Firewall"

    def __init__(self, settings: Settings) -> None:
        self.api_url = settings.firewall_api_url
        self.api_key = settings.firewall_api_key

    def is_configured(self) -> bool:
        return bool(self.api_url and self.api_key)

    def collect(self) -> list[Alert]:
        if not self.is_configured():
            logger.info("VPNFirewallCollector skipped: missing FIREWALL_* credentials in .env.")
            return []
        # Future implementation: query Firewall/VPN API and normalize into `Alert`.
        logger.info("VPNFirewallCollector stub invoked (ready for Firewall API integration).")
        return []


@dataclass
class SyncSummary:
    """Combined synchronization report for alerts and CISA KEV."""

    mode: str
    alerts_synced: int
    cisa_result: CisaSyncResult
    active_collectors: list[str]


class CollectorManager:
    """Orchestrates alert collectors and CISA KEV synchronization."""

    def __init__(
        self,
        db: DatabaseManager,
        settings: Settings = default_settings,
    ) -> None:
        self.db = db
        self.settings = settings
        self.cisa_collector = CisaKevCollector(db=db, settings=settings)
        self.alert_collectors: list[BaseAlertCollector] = self._build_collectors()

    def _build_collectors(self) -> list[BaseAlertCollector]:
        if self.settings.demo_mode:
            return [MockAlertCollector(count=self.settings.mock_alert_count)]
        return [
            EntraIDCollector(self.settings),
            AWSCollector(self.settings),
            EndpointCollector(self.settings),
            VPNFirewallCollector(self.settings),
        ]

    def sync_alerts(self) -> tuple[int, list[str]]:
        """Run all configured alert collectors and persist results to SQLite."""
        collected: list[Alert] = []
        active: list[str] = []

        for collector in self.alert_collectors:
            if collector.is_configured():
                active.append(collector.source_name)
                collected.extend(collector.collect())

        synced = self.db.upsert_alerts(collected)
        return synced, active

    def sync_all(self) -> SyncSummary:
        """Synchronize both alerts and the live CISA KEV threat intelligence feed."""
        alerts_synced, active = self.sync_alerts()
        cisa_result = self.cisa_collector.sync()
        mode = "DEMO MODE" if self.settings.demo_mode else "LIVE MODE"
        return SyncSummary(
            mode=mode,
            alerts_synced=alerts_synced,
            cisa_result=cisa_result,
            active_collectors=active,
        )
