# Painel de Monitoramento de Vulnerabilidades e Ameaças para SOC

Um painel modular de **Blue Team / SecOps** construído com **Python, Streamlit, Plotly, SQLite e Docker**. O projeto normaliza alertas de segurança de múltiplas fontes usando o **Padrão de Conectores (Adapter Pattern)** controlado por `DEMO_MODE` e integra diretamente com o feed JSON oficial da **CISA Known Exploited Vulnerabilities (KEV)**, com cache local em SQLite e fallback gracioso caso não haja conexão.

---

## Principais Funcionalidades

- **Arquitetura em Padrão de Conectores (`DEMO_MODE`):**
  - `DEMO_MODE=true` (padrão para portfólio/demonstração): gera alertas simulados realistas de **Entra ID (M365)**, **AWS**, **Endpoints (EDR/Antivírus)** e **VPN/Firewall**.
  - `DEMO_MODE=false`: ativa os conectores modulares (stubs prontos lendo credenciais via `.env`) para futuras integrações reais via API.
- **Threat Intelligence em Tempo Real (CISA KEV):**
  - Consome o catálogo JSON público oficial da CISA KEV (`known_exploited_vulnerabilities.json`), armazena em cache no SQLite e aplica fallback automático em modo offline.
- **Interface SOC em Dark Mode (Streamlit + Plotly):**
  - 4 KPI Cards no topo (Alertas Abertos, Alertas Críticos, CVEs Ativas CISA KEV e Ativos Impactados).
  - Gráficos interativos de distribuição por severidade e linha do tempo de incidentes por origem.
  - Fila de triagem interativa (`Open` → `Investigating` → `Resolved`) com salvamento direto no SQLite.
  - Exportação do relatório filtrado em **CSV** e **JSON** com um clique.
- **Pronto para Container (Docker):**
  - `Dockerfile` otimizado (`python:3.11-slim`) e `docker-compose.yml` expondo a porta `8501` com volume persistente para o banco SQLite.

---

## Arquitetura

```mermaid
flowchart LR
    subgraph Fontes ["Fontes de Telemetria e Threat Intel"]
        MOCK["Gerador Simulado<br/>(DEMO_MODE=true)"]
        LIVE["Conectores Reais<br/>Entra ID · AWS · EDR · VPN<br/>(DEMO_MODE=false)"]
        CISA["Feed Oficial CISA KEV<br/>JSON (HTTPS)"]
    end

    subgraph Core ["Camada de Coleta e Normalização"]
        MGR["CollectorManager<br/>(Adapter Pattern)"]
        NORM["Contrato Único de Dados<br/>(Alert & CisaKevVulnerability)"]
    end

    subgraph Persistencia ["Armazenamento"]
        DB[("SQLite<br/>alerts · cisa_kev")]
    end

    subgraph UI ["Interface SOC"]
        APP["Dashboard Streamlit<br/>Plotly · Triagem · Exportação CSV/JSON"]
    end

    MOCK --> MGR
    LIVE --> MGR
    CISA --> MGR
    MGR --> NORM --> DB --> APP
    APP -- "Atualização de Status e Sincronização" --> DB
```

---

## Como Executar

### Opção 1: Docker Compose (Recomendado)

1. Copie o arquivo de variáveis de ambiente:
   ```bash
   cp .env.example .env
   ```
2. Suba o container:
   ```bash
   docker compose up --build -d
   ```
3. Acesse o painel no navegador:
   `http://localhost:8501`

### Opção 2: Execução Local (Python 3.11+)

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

## Executando os Testes

```bash
pytest -v
```

---

## Como Plugar Conectores Reais (Modo LIVE)

Para conectar o painel a um ambiente real de produção:

1. Defina `DEMO_MODE=false` no arquivo `.env` e preencha as credenciais **somente leitura (Read-Only)** das fontes desejadas (`ENTRA_*`, `AWS_*`, `EDR_*`, `FIREWALL_*`).
2. Implemente o método `collect()` no adaptador correspondente em `src/collectors/manager.py` (`EntraIDCollector`, `AWSCollector`, `EndpointCollector` ou `VPNFirewallCollector`).
3. Converta o JSON retornado pela API do fornecedor para o contrato único `Alert` (`id`, `timestamp`, `source`, `severity`, `title`, `description`, `asset`, `status`).
4. O `CollectorManager`, o banco SQLite e o painel Streamlit passarão a ingerir, exibir, filtrar e exportar os alertas reais automaticamente, sem precisar alterar a interface.

---

## Estrutura do Projeto

```text
soc-threat-dashboard/
├── .streamlit/
│   └── config.toml                # Tema escuro (Dark Mode SOC)
├── src/
│   ├── __init__.py
│   ├── config.py                  # Carregamento de variáveis de ambiente (.env)
│   ├── database.py                # Gerenciamento SQLite (tabelas: alerts, cisa_kev)
│   ├── models.py                  # Contrato único de dados (Alert e CisaKevVulnerability)
│   └── collectors/
│       ├── __init__.py
│       ├── cisa_kev.py            # Integração real com a API JSON da CISA KEV
│       ├── mock_generator.py      # Gerador de alertas realistas (Entra ID, AWS, Endpoints, VPN)
│       └── manager.py             # Orquestrador (Adapter Pattern: DEMO vs. LIVE)
├── tests/
│   └── test_collectors.py         # Testes unitários com pytest
├── app.py                         # Aplicação Streamlit (Dashboard SOC)
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```
