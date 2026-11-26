"""SOC Threat & Vulnerability Monitoring Dashboard (Streamlit)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import streamlit as st

from src.collectors.manager import CollectorManager
from src.config import settings
from src.database import DatabaseManager
from src.models import VALID_SEVERITIES, VALID_SOURCES, VALID_STATUSES

SEVERITY_COLORS: dict[str, str] = {
    "Critical": "#EF4444",
    "High": "#F97316",
    "Medium": "#EAB308",
    "Low": "#22C55E",
}

SOURCE_COLORS: dict[str, str] = {
    "Entra ID": "#38BDF8",
    "AWS": "#F59E0B",
    "Endpoint": "#A855F7",
    "VPN/Firewall": "#10B981",
}

VENDOR_PRESETS: list[str] = [
    "All",
    "Microsoft",
    "Fortinet",
    "Linux",
    "OpenVPN",
    "Cisco",
    "AWS",
    "Palo Alto",
    "Citrix",
    "Apache",
    "Apple",
]

st.set_page_config(
    page_title="Painel SOC de Ameaças",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom SOC dark-mode styling
st.markdown(
    """
    <style>
        .mode-badge {
            display: inline-block;
            padding: 0.35rem 0.75rem;
            border-radius: 9999px;
            font-weight: 700;
            font-size: 0.85rem;
            letter-spacing: 0.06em;
            margin-bottom: 0.75rem;
        }
        .mode-demo {
            background-color: rgba(249, 115, 22, 0.2);
            color: #FB923C;
            border: 1px solid #F97316;
        }
        .mode-live {
            background-color: rgba(34, 197, 94, 0.2);
            color: #4ADE80;
            border: 1px solid #22C55E;
        }
        div[data-testid="stMetric"] {
            background-color: #111827;
            border: 1px solid #1F2937;
            padding: 1rem;
            border-radius: 0.65rem;
        }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_services() -> tuple[DatabaseManager, CollectorManager]:
    """Initialize SQLite database and CollectorManager singletons."""
    db = DatabaseManager(settings.database_path)
    manager = CollectorManager(db=db, settings=settings)
    return db, manager


def bootstrap_data(db: DatabaseManager, manager: CollectorManager) -> None:
    """Populate initial data on first startup if tables are empty."""
    if "bootstrapped" not in st.session_state:
        if db.count_alerts() == 0 or db.count_cisa_kev() == 0:
            summary = manager.sync_all()
            st.session_state["last_sync"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            st.session_state["cisa_source"] = summary.cisa_result.source
        st.session_state["bootstrapped"] = True


def render_sidebar(manager: CollectorManager) -> tuple[list[str], list[str], list[str]]:
    """Render sidebar controls, mode badge, filters, and manual sync button."""
    with st.sidebar:
        st.title("🛡️ Controles SOC")

        if settings.demo_mode:
            st.markdown(
                '<div class="mode-badge mode-demo">● DEMO MODE</div>',
                unsafe_allow_html=True,
            )
            st.caption("Usando alertas simulados (Entra ID, AWS, Endpoint e VPN) + feed real da CISA KEV.")
        else:
            st.markdown(
                '<div class="mode-badge mode-live">● LIVE MODE</div>',
                unsafe_allow_html=True,
            )
            st.caption("Conectado aos adaptadores LIVE configurados + feed real da CISA KEV.")

        if st.button("🔄 Atualizar Feeds / Sincronizar", use_container_width=True, type="primary"):
            with st.spinner("Sincronizando alertas e feed oficial da CISA KEV..."):
                summary = manager.sync_all()
                st.session_state["last_sync"] = datetime.now(timezone.utc).strftime(
                    "%Y-%m-%d %H:%M UTC"
                )
                st.session_state["cisa_source"] = summary.cisa_result.source
                if summary.cisa_result.error:
                    st.warning(
                        f"CISA KEV offline fallback ({summary.cisa_result.source}): "
                        f"{summary.cisa_result.synced_count} CVEs carregadas."
                    )
                else:
                    st.success(
                        f"Sincronizado! {summary.alerts_synced} alertas | "
                        f"{summary.cisa_result.synced_count} CVEs (CISA KEV)."
                    )

        if "last_sync" in st.session_state:
            st.caption(f"Última sincronização: {st.session_state['last_sync']}")

        st.divider()
        st.subheader("Filtros de Alertas")

        selected_sources = st.multiselect(
            "Origem (Source)",
            options=list(VALID_SOURCES),
            default=list(VALID_SOURCES),
        )
        selected_severities = st.multiselect(
            "Severidade (Severity)",
            options=list(VALID_SEVERITIES),
            default=list(VALID_SEVERITIES),
        )
        selected_statuses = st.multiselect(
            "Status",
            options=list(VALID_STATUSES),
            default=list(VALID_STATUSES),
        )

    return selected_sources, selected_severities, selected_statuses


def render_overview_tab(
    db: DatabaseManager,
    sources: list[str],
    severities: list[str],
    statuses: list[str],
) -> None:
    """Render Tab 1: SOC Overview KPIs, Plotly charts, interactive triage table, and exports."""
    alerts = db.get_alerts(sources=sources, severities=severities, statuses=statuses)
    total_kev = db.count_cisa_kev()

    open_alerts = sum(1 for a in alerts if a.status == "Open")
    critical_alerts = sum(1 for a in alerts if a.severity == "Critical")
    impacted_assets = len({a.asset for a in alerts})

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total de Alertas Abertos", open_alerts)
    col2.metric("Alertas Críticos", critical_alerts)
    col3.metric("CVEs Ativas (CISA KEV)", f"{total_kev:,}")
    col4.metric("Ativos Impactados", impacted_assets)

    if not alerts:
        st.info("Nenhum alerta encontrado para os filtros selecionados.")
        return

    df = pd.DataFrame([a.to_dict() for a in alerts])
    df["timestamp_dt"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")

    chart_col1, chart_col2 = st.columns([1, 1.5])

    with chart_col1:
        sev_counts = (
            df["severity"]
            .value_counts()
            .reindex(list(VALID_SEVERITIES), fill_value=0)
            .reset_index()
        )
        sev_counts.columns = ["Severity", "Count"]
        fig_sev = px.pie(
            sev_counts,
            names="Severity",
            values="Count",
            hole=0.52,
            color="Severity",
            color_discrete_map=SEVERITY_COLORS,
            title="Distribuição por Severidade",
        )
        fig_sev.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#F8FAFC",
            legend_title_text="Severidade",
            margin=dict(t=45, b=15, l=15, r=15),
        )
        st.plotly_chart(fig_sev, use_container_width=True)

    with chart_col2:
        timeline_df = df.dropna(subset=["timestamp_dt"]).copy()
        timeline_df["date"] = timeline_df["timestamp_dt"].dt.floor("D")
        grouped = timeline_df.groupby(["date", "source"]).size().reset_index(name="Incidents")
        fig_timeline = px.bar(
            grouped,
            x="date",
            y="Incidents",
            color="source",
            color_discrete_map=SOURCE_COLORS,
            title="Linha do Tempo de Incidentes por Origem",
            labels={"date": "Data (UTC)", "Incidents": "Alertas", "source": "Origem"},
        )
        fig_timeline.update_layout(
            barmode="stack",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#F8FAFC",
            margin=dict(t=45, b=15, l=15, r=15),
        )
        st.plotly_chart(fig_timeline, use_container_width=True)

    st.subheader("Fila de Triagem de Alertas (Editável)")
    st.caption("Altere o campo **status** (`Open` → `Investigating` → `Resolved`) e clique em **Salvar Alterações** para persistir no SQLite.")

    display_df = df[
        ["id", "timestamp", "source", "severity", "title", "asset", "status", "description"]
    ].copy()

    edited_df = st.data_editor(
        display_df,
        use_container_width=True,
        hide_index=True,
        disabled=["id", "timestamp", "source", "severity", "title", "asset", "description"],
        column_config={
            "id": st.column_config.TextColumn("ID", width="small"),
            "timestamp": st.column_config.TextColumn("Timestamp (UTC)", width="medium"),
            "source": st.column_config.TextColumn("Origem", width="small"),
            "severity": st.column_config.TextColumn("Severidade", width="small"),
            "title": st.column_config.TextColumn("Título", width="large"),
            "asset": st.column_config.TextColumn("Ativo", width="medium"),
            "status": st.column_config.SelectboxColumn(
                "Status",
                options=list(VALID_STATUSES),
                required=True,
                width="small",
            ),
            "description": st.column_config.TextColumn("Descrição", width="large"),
        },
        key="alerts_editor",
    )

    action_col1, action_col2, action_col3 = st.columns([1.4, 1, 1])

    with action_col1:
        if st.button("💾 Salvar Alterações de Status", use_container_width=True):
            updated = 0
            original_status = dict(zip(display_df["id"], display_df["status"]))
            for _, row in edited_df.iterrows():
                alert_id = str(row["id"])
                new_status = str(row["status"])
                if original_status.get(alert_id) != new_status:
                    if db.update_alert_status(alert_id, new_status):
                        updated += 1
            if updated > 0:
                st.success(f"{updated} alerta(s) atualizado(s) no SQLite.")
                st.rerun()
            else:
                st.info("Nenhuma alteração de status detectada.")

    export_records = edited_df.to_dict(orient="records")
    csv_bytes = edited_df.to_csv(index=False).encode("utf-8")
    json_bytes = json.dumps(export_records, indent=2, ensure_ascii=False).encode("utf-8")

    with action_col2:
        st.download_button(
            label="⬇️ Exportar CSV",
            data=csv_bytes,
            file_name="soc_alerts_report.csv",
            mime="text/csv",
            use_container_width=True,
        )

    with action_col3:
        st.download_button(
            label="⬇️ Exportar JSON",
            data=json_bytes,
            file_name="soc_alerts_report.json",
            mime="application/json",
            use_container_width=True,
        )


def render_threat_intel_tab(db: DatabaseManager) -> None:
    """Render Tab 2: Real-time CISA KEV Threat Intelligence explorer."""
    st.subheader("CISA Known Exploited Vulnerabilities (KEV) — Feed Oficial")
    cisa_source = st.session_state.get("cisa_source", "cache")
    st.caption(
        f"Fonte atual do catálogo: `{cisa_source}` | Total em cache SQLite: **{db.count_cisa_kev():,}** CVEs."
    )

    filter_col1, filter_col2, filter_col3 = st.columns([1.2, 1.8, 0.8])
    with filter_col1:
        vendor_filter = st.selectbox("Filtrar por Fornecedor / Tecnologia", options=VENDOR_PRESETS)
    with filter_col2:
        cve_search = st.text_input(
            "Buscar por CVE ID ou palavra-chave",
            placeholder="Ex: CVE-2024-21762, FortiOS, RCE...",
        )
    with filter_col3:
        result_limit = st.selectbox("Limite", options=[25, 50, 100, 250], index=1)

    kev_entries = db.get_cisa_kev(
        vendor_filter=vendor_filter,
        cve_search=cve_search,
        limit=int(result_limit),
    )

    if not kev_entries:
        st.warning("Nenhuma vulnerabilidade encontrada para os critérios informados.")
        return

    kev_df = pd.DataFrame(
        [
            {
                "cveID": item.cve_id,
                "vendorProject": item.vendor_project,
                "product": item.product,
                "dateAdded": item.date_added,
                "dueDate": item.due_date,
                "ransomwareUse": item.known_ransomware_campaign_use,
                "shortDescription": item.short_description,
                "requiredAction": item.required_action,
            }
            for item in kev_entries
        ]
    )

    st.dataframe(
        kev_df,
        use_container_width=True,
        hide_index=True,
        column_config={
            "cveID": st.column_config.TextColumn("CVE ID", width="small"),
            "vendorProject": st.column_config.TextColumn("Vendor", width="small"),
            "product": st.column_config.TextColumn("Product", width="medium"),
            "dateAdded": st.column_config.TextColumn("Date Added", width="small"),
            "dueDate": st.column_config.TextColumn("Due Date", width="small"),
            "ransomwareUse": st.column_config.TextColumn("Ransomware", width="small"),
            "shortDescription": st.column_config.TextColumn("Short Description", width="large"),
            "requiredAction": st.column_config.TextColumn("Required Action", width="large"),
        },
    )


def main() -> None:
    """Entry point for the Streamlit SOC Threat Dashboard."""
    db, manager = get_services()
    bootstrap_data(db, manager)

    st.title("🛡️ Painel SOC de Monitoramento de Ameaças e Vulnerabilidades")
    st.caption(
        "Console unificado de SecOps normalizando alertas de múltiplas fontes com inteligência de ameaças real da CISA KEV."
    )

    sources, severities, statuses = render_sidebar(manager)

    tab1, tab2 = st.tabs(
        [
            "📊 Visão Geral (SOC Overview)",
            "🌐 Threat Intel (CISA KEV - Dados Reais)",
        ]
    )

    with tab1:
        render_overview_tab(db, sources, severities, statuses)

    with tab2:
        render_threat_intel_tab(db)


if __name__ == "__main__":
    main()
