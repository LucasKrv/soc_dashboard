"""Unit tests for alert normalization, SQLite persistence, mock generation, and CISA KEV."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from src.collectors.cisa_kev import CisaKevCollector, normalize_kev_entry
from src.collectors.manager import CollectorManager
from src.collectors.mock_generator import generate_mock_alerts
from src.config import Settings
from src.database import DatabaseManager
from src.models import Alert, VALID_SEVERITIES, VALID_SOURCES, VALID_STATUSES


def _make_settings(tmp_path: Path, demo_mode: bool = True) -> Settings:
    return Settings(
        demo_mode=demo_mode,
        database_path=tmp_path / "test_soc.db",
        cisa_kev_url="https://example.invalid/kev.json",
        cisa_request_timeout=5,
        mock_alert_count=20,
    )


def test_alert_model_validation() -> None:
    alert = Alert(
        id="ALT-TEST001",
        timestamp="2026-01-15T12:00:00+00:00",
        source="Entra ID",
        severity="Critical",
        title="Impossible Travel",
        description="Suspicious login detected.",
        asset="alice@example.org",
        status="Open",
    )
    assert alert.id == "ALT-TEST001"
    assert alert.to_dict()["severity"] == "Critical"

    with pytest.raises(ValueError):
        Alert(
            id="ALT-BAD01",
            timestamp="2026-01-15T12:00:00+00:00",
            source="InvalidSource",  # type: ignore[arg-type]
            severity="High",
            title="Bad Source",
            description="Should fail.",
            asset="host-01",
        )

    with pytest.raises(ValueError):
        Alert(
            id="ALT-BAD02",
            timestamp="not-a-timestamp",
            source="AWS",
            severity="High",
            title="Bad Timestamp",
            description="Should fail.",
            asset="arn:aws:s3:::bucket",
        )


def test_mock_generator_produces_valid_normalized_alerts() -> None:
    alerts = generate_mock_alerts(count=25, seed=123)
    assert len(alerts) == 25
    sources_seen = {a.source for a in alerts}
    assert sources_seen == set(VALID_SOURCES)

    for alert in alerts:
        assert alert.severity in VALID_SEVERITIES
        assert alert.status in VALID_STATUSES
        assert alert.asset


def test_sqlite_alert_crud_and_status_persistence(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "soc.db")
    alerts = generate_mock_alerts(count=12, seed=7)
    inserted = db.upsert_alerts(alerts)
    assert inserted == 12
    assert db.count_alerts() == 12

    target_id = alerts[0].id
    assert db.update_alert_status(target_id, "Resolved") is True

    # Re-upserting the same alerts must preserve analyst-updated status
    db.upsert_alerts(alerts)
    updated = [a for a in db.get_alerts() if a.id == target_id][0]
    assert updated.status == "Resolved"

    # Filtering by severity and status
    resolved_only = db.get_alerts(statuses=["Resolved"])
    assert any(a.id == target_id for a in resolved_only)


def test_cisa_kev_normalization_and_live_sync(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    db = DatabaseManager(cfg.database_path)
    collector = CisaKevCollector(db=db, settings=cfg)

    sample_payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-99999",
                "vendorProject": "Fortinet",
                "product": "FortiOS",
                "vulnerabilityName": "Test RCE",
                "dateAdded": "2025-01-10",
                "shortDescription": "Test description.",
                "requiredAction": "Apply vendor patch.",
                "dueDate": "2025-01-31",
                "knownRansomwareCampaignUse": "Known",
                "notes": "",
            }
        ]
    }

    mock_response = MagicMock()
    mock_response.json.return_value = sample_payload
    mock_response.raise_for_status.return_value = None

    with patch("src.collectors.cisa_kev.requests.get", return_value=mock_response):
        result = collector.sync()

    assert result.source == "live"
    assert result.synced_count == 1
    assert db.count_cisa_kev() == 1

    fetched = db.get_cisa_kev(vendor_filter="Fortinet", cve_search="CVE-2024-99999")
    assert len(fetched) == 1
    assert fetched[0].product == "FortiOS"


def test_cisa_kev_graceful_offline_fallback(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    db = DatabaseManager(cfg.database_path)
    collector = CisaKevCollector(db=db, settings=cfg)

    with patch(
        "src.collectors.cisa_kev.requests.get",
        side_effect=requests.ConnectionError("No internet"),
    ):
        result = collector.sync()

    assert result.source == "offline_fallback"
    assert result.synced_count > 0
    assert result.error is not None
    assert db.count_cisa_kev() == result.synced_count


def test_collector_manager_demo_and_live_modes(tmp_path: Path) -> None:
    demo_cfg = _make_settings(tmp_path, demo_mode=True)
    db = DatabaseManager(demo_cfg.database_path)
    demo_manager = CollectorManager(db=db, settings=demo_cfg)
    synced, active = demo_manager.sync_alerts()
    assert synced == 20
    assert active == ["Demo Simulator"]

    live_cfg = _make_settings(tmp_path, demo_mode=False)
    live_manager = CollectorManager(db=db, settings=live_cfg)
    live_synced, live_active = live_manager.sync_alerts()
    assert live_synced == 0
    assert live_active == []


def test_normalize_kev_entry_defaults() -> None:
    entry = normalize_kev_entry({"cveID": "CVE-2025-0001"}, "2026-01-01T00:00:00+00:00")
    assert entry.cve_id == "CVE-2025-0001"
    assert entry.vendor_project == "Unknown"
    assert entry.known_ransomware_campaign_use == "Unknown"
