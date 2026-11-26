# SOC Threat & Vulnerability Monitoring Dashboard

A modular **Blue Team / SecOps** monitoring dashboard built with **Python, Streamlit, Plotly, SQLite, and Docker**. It normalizes security alerts from multiple telemetry sources using the **Adapter Pattern** (`DEMO_MODE` vs. `LIVE_MODE`) and integrates directly with the official **CISA Known Exploited Vulnerabilities (KEV)** JSON feed with local SQLite caching and graceful offline fallback.

---

## Key Features

- **Adapter Pattern Architecture (`DEMO_MODE` toggle):**
  - `DEMO_MODE=true` (default): generates realistic synthetic alerts across **Entra ID (M365)**, **AWS**, **Endpoints (EDR/AV)**, and **VPN/Firewall**.
  - `DEMO_MODE=false`: activates modular live connector stubs reading credentials from `.env`, ready for production API integration.
- **Real-Time Threat Intelligence (CISA KEV):**
  - Consumes the official CISA KEV JSON catalog (`known_exploited_vulnerabilities.json`), caches entries in SQLite, and falls back gracefully when offline.
- **Dark-Mode SOC Interface (Streamlit + Plotly):**
  - Top-level KPI cards (Open Alerts, Critical Alerts, Active CISA KEV CVEs, Impacted Assets).
  - Interactive severity distribution and incident timeline charts.
  - Editable alert triage queue (`Open` → `Investigating` → `Resolved`) persisted directly to SQLite.
  - One-click **CSV** and **JSON** export for filtered incident reports.
- **Container-Ready:**
  - Slim Python 3.11 Docker image and `docker-compose.yml` with persistent SQLite volume.

---

## Architecture

```mermaid
flowchart LR
    subgraph Sources ["Telemetry & Threat Intel Sources"]
        MOCK["Mock Generator<br/>(DEMO_MODE=true)"]
        LIVE["Live Connectors<br/>Entra ID · AWS · EDR · VPN<br/>(DEMO_MODE=false)"]
        CISA["CISA KEV Official<br/>JSON Feed (HTTPS)"]
    end

    subgraph Core ["Collector & Normalization Layer"]
        MGR["CollectorManager<br/>(Adapter Pattern)"]
        NORM["Normalized Data Contracts<br/>(Alert & CisaKevVulnerability)"]
    end

    subgraph Storage ["Persistence"]
        DB[("SQLite<br/>alerts · cisa_kev")]
    end

    subgraph UI ["Presentation Layer"]
        APP["Streamlit SOC Dashboard<br/>Plotly · Triage · CSV/JSON Export"]
    end

    MOCK --> MGR
    LIVE --> MGR
    CISA --> MGR
    MGR --> NORM --> DB --> APP
    APP -- "Status Updates & Manual Sync" --> DB
```

---

## Quick Start

### Option 1: Docker Compose (Recommended)

1. Copy the environment template:
   ```bash
   cp .env.example .env
   ```
2. Build and start the container:
   ```bash
   docker compose up --build -d
   ```
3. Open the dashboard in your browser at:
   `http://localhost:8501`

### Option 2: Run Locally (Python 3.11+)

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
cp .env.example .env
streamlit run app.py
```

---

## Running Tests

```bash
pytest -v
```

---

## Plugging in Real LIVE Connectors

When transitioning from portfolio/demo mode to a real environment:

1. Set `DEMO_MODE=false` in `.env` and populate the corresponding **read-only** API credentials (`ENTRA_*`, `AWS_*`, `EDR_*`, `FIREWALL_*`).
2. Implement the `collect()` method in the target adapter inside `src/collectors/manager.py` (e.g., `EntraIDCollector`, `AWSCollector`, `EndpointCollector`, `VPNFirewallCollector`).
3. Map each vendor's raw JSON payload to the unified `Alert` dataclass (`id`, `timestamp`, `source`, `severity`, `title`, `description`, `asset`, `status`).
4. The `CollectorManager`, SQLite layer, and Streamlit UI will automatically ingest, store, visualize, and export the live alerts without any UI changes.

---

## Project Structure

```text
soc-threat-dashboard/
├── .streamlit/
│   └── config.toml                # SOC dark mode theme
├── src/
│   ├── __init__.py
│   ├── config.py                  # Environment variables (.env) and Settings
│   ├── database.py                # SQLite schema & CRUD (alerts, cisa_kev)
│   ├── models.py                  # Normalized Alert & CisaKevVulnerability contracts
│   └── collectors/
│       ├── __init__.py
│       ├── cisa_kev.py            # Live CISA KEV JSON collector with SQLite cache
│       ├── mock_generator.py      # Realistic synthetic SOC alert generator
│       └── manager.py             # Adapter Pattern orchestrator (DEMO vs. LIVE)
├── tests/
│   └── test_collectors.py         # Pytest unit test suite
├── app.py                         # Streamlit SOC dashboard
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```
