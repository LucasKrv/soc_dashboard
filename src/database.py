"""SQLite persistence layer for normalized alerts and CISA KEV cache."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Iterable

from src.models import Alert, CisaKevVulnerability, VALID_STATUSES


class DatabaseManager:
    """Manages SQLite schema initialization and CRUD operations."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        """Create required tables and indexes if they do not exist."""
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    asset TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Open'
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_source ON alerts(source);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

                CREATE TABLE IF NOT EXISTS cisa_kev (
                    cve_id TEXT PRIMARY KEY,
                    vendor_project TEXT NOT NULL,
                    product TEXT NOT NULL,
                    vulnerability_name TEXT NOT NULL,
                    date_added TEXT NOT NULL,
                    short_description TEXT NOT NULL,
                    required_action TEXT NOT NULL,
                    due_date TEXT NOT NULL,
                    known_ransomware_campaign_use TEXT NOT NULL DEFAULT 'Unknown',
                    notes TEXT NOT NULL DEFAULT '',
                    fetched_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_cisa_date_added ON cisa_kev(date_added DESC);
                CREATE INDEX IF NOT EXISTS idx_cisa_vendor ON cisa_kev(vendor_project);
                """
            )

    def upsert_alerts(self, alerts: Iterable[Alert]) -> int:
        """Insert new alerts or update existing metadata while preserving analyst status."""
        records = [
            (
                alert.id,
                alert.timestamp,
                alert.source,
                alert.severity,
                alert.title,
                alert.description,
                alert.asset,
                alert.status,
            )
            for alert in alerts
        ]
        if not records:
            return 0

        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO alerts (
                    id, timestamp, source, severity, title, description, asset, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    timestamp = excluded.timestamp,
                    source = excluded.source,
                    severity = excluded.severity,
                    title = excluded.title,
                    description = excluded.description,
                    asset = excluded.asset
                """,
                records,
            )
        return len(records)

    def get_alerts(
        self,
        sources: list[str] | None = None,
        severities: list[str] | None = None,
        statuses: list[str] | None = None,
    ) -> list[Alert]:
        """Query alerts with optional source, severity, and status filters."""
        query = "SELECT id, timestamp, source, severity, title, description, asset, status FROM alerts"
        conditions: list[str] = []
        params: list[str] = []

        if sources:
            placeholders = ",".join("?" for _ in sources)
            conditions.append(f"source IN ({placeholders})")
            params.extend(sources)
        if severities:
            placeholders = ",".join("?" for _ in severities)
            conditions.append(f"severity IN ({placeholders})")
            params.extend(severities)
        if statuses:
            placeholders = ",".join("?" for _ in statuses)
            conditions.append(f"status IN ({placeholders})")
            params.extend(statuses)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY timestamp DESC"

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()

        return [
            Alert(
                id=row["id"],
                timestamp=row["timestamp"],
                source=row["source"],
                severity=row["severity"],
                title=row["title"],
                description=row["description"],
                asset=row["asset"],
                status=row["status"],
            )
            for row in rows
        ]

    def update_alert_status(self, alert_id: str, new_status: str) -> bool:
        """Update the triage status of a single alert."""
        if new_status not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{new_status}'. Expected one of {VALID_STATUSES}.")

        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE alerts SET status = ? WHERE id = ?",
                (new_status, alert_id),
            )
            return cursor.rowcount > 0

    def upsert_cisa_kev(self, vulnerabilities: Iterable[CisaKevVulnerability]) -> int:
        """Insert or update CISA KEV entries in SQLite cache."""
        records = [
            (
                v.cve_id,
                v.vendor_project,
                v.product,
                v.vulnerability_name,
                v.date_added,
                v.short_description,
                v.required_action,
                v.due_date,
                v.known_ransomware_campaign_use,
                v.notes,
                v.fetched_at,
            )
            for v in vulnerabilities
        ]
        if not records:
            return 0

        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO cisa_kev (
                    cve_id,
                    vendor_project,
                    product,
                    vulnerability_name,
                    date_added,
                    short_description,
                    required_action,
                    due_date,
                    known_ransomware_campaign_use,
                    notes,
                    fetched_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    vendor_project = excluded.vendor_project,
                    product = excluded.product,
                    vulnerability_name = excluded.vulnerability_name,
                    date_added = excluded.date_added,
                    short_description = excluded.short_description,
                    required_action = excluded.required_action,
                    due_date = excluded.due_date,
                    known_ransomware_campaign_use = excluded.known_ransomware_campaign_use,
                    notes = excluded.notes,
                    fetched_at = excluded.fetched_at
                """,
                records,
            )
        return len(records)

    def get_cisa_kev(
        self,
        vendor_filter: str | None = None,
        cve_search: str | None = None,
        limit: int = 200,
    ) -> list[CisaKevVulnerability]:
        """Query cached CISA KEV vulnerabilities ordered by date_added descending."""
        query = (
            "SELECT cve_id, vendor_project, product, vulnerability_name, date_added, "
            "short_description, required_action, due_date, known_ransomware_campaign_use, "
            "notes, fetched_at FROM cisa_kev"
        )
        conditions: list[str] = []
        params: list[str | int] = []

        if vendor_filter and vendor_filter != "All":
            conditions.append("(LOWER(vendor_project) LIKE ? OR LOWER(product) LIKE ?)")
            pattern = f"%{vendor_filter.lower()}%"
            params.extend([pattern, pattern])

        if cve_search:
            conditions.append(
                "(LOWER(cve_id) LIKE ? OR LOWER(vulnerability_name) LIKE ? OR LOWER(short_description) LIKE ?)"
            )
            pattern = f"%{cve_search.strip().lower()}%"
            params.extend([pattern, pattern, pattern])

        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY date_added DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()

        return [
            CisaKevVulnerability(
                cve_id=row["cve_id"],
                vendor_project=row["vendor_project"],
                product=row["product"],
                vulnerability_name=row["vulnerability_name"],
                date_added=row["date_added"],
                short_description=row["short_description"],
                required_action=row["required_action"],
                due_date=row["due_date"],
                known_ransomware_campaign_use=row["known_ransomware_campaign_use"],
                notes=row["notes"],
                fetched_at=row["fetched_at"],
            )
            for row in rows
        ]

    def count_cisa_kev(self) -> int:
        """Return total number of CISA KEV entries stored in SQLite."""
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS total FROM cisa_kev").fetchone()
            return int(row["total"]) if row else 0

    def count_alerts(self) -> int:
        """Return total number of alerts stored in SQLite."""
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS total FROM alerts").fetchone()
            return int(row["total"]) if row else 0
