"""Realistic synthetic SOC alert generator for DEMO_MODE."""

from __future__ import annotations

import hashlib
import random
from datetime import datetime, timedelta, timezone

from src.models import Alert, AlertSeverity, AlertSource, AlertStatus

ALERT_TEMPLATES: list[dict[str, str]] = [
    # Entra ID (M365)
    {
        "source": "Entra ID",
        "severity": "Critical",
        "title": "Impossible Travel Activity Detected",
        "description": "User authenticated from Sao Paulo (BR) and Frankfurt (DE) within 18 minutes via legacy IMAP protocol.",
        "asset_pool": "users",
    },
    {
        "source": "Entra ID",
        "severity": "High",
        "title": "MFA Fatigue / Push Bombing Attempt",
        "description": "14 consecutive MFA push denials followed by an approval from an unrecognized mobile device.",
        "asset_pool": "users",
    },
    {
        "source": "Entra ID",
        "severity": "High",
        "title": "Privileged Role Assignment Outside Change Window",
        "description": "Global Administrator role granted to a non-PIM account without an approved ticket.",
        "asset_pool": "users",
    },
    {
        "source": "Entra ID",
        "severity": "Medium",
        "title": "Password Spray Against Multiple Accounts",
        "description": "Single external IP attempted authentication across 22 user accounts with 95% failure rate.",
        "asset_pool": "users",
    },
    {
        "source": "Entra ID",
        "severity": "Low",
        "title": "New OAuth App Consent Granted",
        "description": "User consented to a third-party SaaS application requesting Mail.Read permissions.",
        "asset_pool": "users",
    },
    # AWS
    {
        "source": "AWS",
        "severity": "Critical",
        "title": "Root Account Console Login Without Hardware MFA",
        "description": "AWS root account signed in from an unfamiliar ASN outside corporate egress IP ranges.",
        "asset_pool": "aws",
    },
    {
        "source": "AWS",
        "severity": "Critical",
        "title": "Public S3 Bucket Policy Applied to Production Data",
        "description": "Bucket ACL modified to grant s3:GetObject to Principal '*' on a bucket tagged Confidential.",
        "asset_pool": "aws",
    },
    {
        "source": "AWS",
        "severity": "High",
        "title": "GuardDuty: IAM User Credentials Exfiltrated",
        "description": "Temporary EC2 instance profile credentials were invoked from an external non-AWS IP address.",
        "asset_pool": "aws",
    },
    {
        "source": "AWS",
        "severity": "Medium",
        "title": "Security Group Opened Port 22 to 0.0.0.0/0",
        "description": "Inbound SSH rule added to production VPC security group without bastion restriction.",
        "asset_pool": "aws",
    },
    {
        "source": "AWS",
        "severity": "Low",
        "title": "CloudTrail Logging Configuration Modified",
        "description": "Log file validation flag was toggled on a non-production sandbox trail.",
        "asset_pool": "aws",
    },
    # Endpoint (EDR/AV)
    {
        "source": "Endpoint",
        "severity": "Critical",
        "title": "LSASS Memory Dump Attempt Blocked",
        "description": "EDR prevented an unsigned binary from accessing lsass.exe memory space (MITRE T1003.001).",
        "asset_pool": "endpoints",
    },
    {
        "source": "Endpoint",
        "severity": "High",
        "title": "Encoded PowerShell Execution via Office Macro",
        "description": "winword.exe spawned powershell.exe with -EncodedCommand attempting outbound download.",
        "asset_pool": "endpoints",
    },
    {
        "source": "Endpoint",
        "severity": "High",
        "title": "Suspicious Persistence via Scheduled Task",
        "description": "New scheduled task created pointing to a binary in C:\\Users\\Public\\AppData.",
        "asset_pool": "endpoints",
    },
    {
        "source": "Endpoint",
        "severity": "Medium",
        "title": "Potentially Unwanted Tool (Mimikatz Variant) Quarantined",
        "description": "Antivirus quarantined a dual-use credential auditing binary downloaded to Downloads folder.",
        "asset_pool": "endpoints",
    },
    {
        "source": "Endpoint",
        "severity": "Low",
        "title": "Outdated EDR Sensor Version Detected",
        "description": "Host is running an EDR agent two minor versions behind the baseline policy.",
        "asset_pool": "endpoints",
    },
    # VPN / Firewall
    {
        "source": "VPN/Firewall",
        "severity": "Critical",
        "title": "SSL VPN Exploitation Signature Triggered",
        "description": "Perimeter IPS blocked malformed HTTP payload matching known SSL VPN out-of-bounds write exploit.",
        "asset_pool": "network",
    },
    {
        "source": "VPN/Firewall",
        "severity": "High",
        "title": "C2 Beaconing Pattern to Newly Registered Domain",
        "description": "Internal host established periodic HTTPS beacons every 60 seconds to a low-reputation domain.",
        "asset_pool": "network",
    },
    {
        "source": "VPN/Firewall",
        "severity": "Medium",
        "title": "Brute-Force Attempt Against VPN Gateway",
        "description": "Over 300 failed SSL VPN login attempts observed from a Tor exit node within 10 minutes.",
        "asset_pool": "network",
    },
    {
        "source": "VPN/Firewall",
        "severity": "Medium",
        "title": "Anomalous Outbound Data Transfer Over Non-Standard Port",
        "description": "4.2 GB uploaded over TCP/8443 to an uncategorized cloud storage endpoint.",
        "asset_pool": "network",
    },
    {
        "source": "VPN/Firewall",
        "severity": "Low",
        "title": "Port Scan Detected on DMZ Interface",
        "description": "External scanner probed TCP ports 21-443 across DMZ public IP range.",
        "asset_pool": "network",
    },
]

ASSET_POOLS: dict[str, list[str]] = {
    "users": [
        "alice.silva@example.org",
        "bob.santos@example.org",
        "carla.mendes@example.org",
        "diego.oliveira@example.org",
        "svc-backup-admin@example.org",
    ],
    "aws": [
        "arn:aws:iam::123456789012:root",
        "arn:aws:s3:::prod-analytics-datalake",
        "arn:aws:ec2:us-east-1:123456789012:instance/i-0a1b2c3d4e5f",
        "arn:aws:ec2:us-east-1:123456789012:security-group/sg-09f8e7d6",
        "arn:aws:iam::123456789012:role/ci-deploy-role",
    ],
    "endpoints": [
        "WKSTN-FIN-042",
        "WKSTN-DEV-118",
        "SRV-APP-PROD-03",
        "SRV-AD-DC01",
        "LAPTOP-EXEC-007",
    ],
    "network": [
        "fw-edge-01 (198.51.100.24)",
        "vpn-gw-sp-02 (203.0.113.15)",
        "10.20.14.88 -> 198.51.100.77",
        "dmz-waf-01 (203.0.113.42)",
        "10.10.5.19 -> 192.0.2.99",
    ],
}

STATUS_WEIGHTS: list[tuple[AlertStatus, float]] = [
    ("Open", 0.55),
    ("Investigating", 0.25),
    ("Resolved", 0.20),
]


def _pick_status(rng: random.Random) -> AlertStatus:
    roll = rng.random()
    cumulative = 0.0
    for status, weight in STATUS_WEIGHTS:
        cumulative += weight
        if roll <= cumulative:
            return status
    return "Open"


def generate_mock_alerts(
    count: int = 45,
    seed: int | None = 42,
    days_back: int = 14,
) -> list[Alert]:
    """Generate a deterministic or randomized set of realistic SOC alerts."""
    rng = random.Random(seed)
    now = datetime.now(timezone.utc)
    alerts: list[Alert] = []

    for index in range(count):
        template = ALERT_TEMPLATES[index % len(ALERT_TEMPLATES)]
        if index >= len(ALERT_TEMPLATES):
            template = rng.choice(ALERT_TEMPLATES)

        asset = rng.choice(ASSET_POOLS[template["asset_pool"]])
        offset_minutes = rng.randint(5, days_back * 24 * 60)
        timestamp = (now - timedelta(minutes=offset_minutes)).replace(microsecond=0).isoformat()
        status = _pick_status(rng)

        raw_key = f"{index}-{template['source']}-{template['title']}-{asset}"
        digest = hashlib.sha1(raw_key.encode("utf-8")).hexdigest()[:8].upper()
        alert_id = f"ALT-{digest}"

        alerts.append(
            Alert(
                id=alert_id,
                timestamp=timestamp,
                source=template["source"],  # type: ignore[arg-type]
                severity=template["severity"],  # type: ignore[arg-type]
                title=template["title"],
                description=template["description"],
                asset=asset,
                status=status,
            )
        )

    return alerts
