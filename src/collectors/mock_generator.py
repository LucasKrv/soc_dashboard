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
        "title": "Viagem Impossível Detectada (Impossible Travel)",
        "description": "Usuário autenticou a partir de São Paulo (BR) e Frankfurt (DE) em um intervalo de 18 minutos via protocolo IMAP legado.",
        "asset_pool": "users",
    },
    {
        "source": "Entra ID",
        "severity": "High",
        "title": "Tentativa de Fadiga de MFA (Push Bombing)",
        "description": "14 solicitações de MFA recusadas em sequência seguidas por uma aprovação em dispositivo móvel não reconhecido.",
        "asset_pool": "users",
    },
    {
        "source": "Entra ID",
        "severity": "High",
        "title": "Atribuição de Privilégio Elevado Fora da Janela de Mudança",
        "description": "Função Global Administrator concedida a uma conta sem PIM e sem chamado aprovado.",
        "asset_pool": "users",
    },
    {
        "source": "Entra ID",
        "severity": "Medium",
        "title": "Ataque de Password Spray em Múltiplas Contas",
        "description": "Único IP externo tentou autenticação em 22 contas corporativas com taxa de falha de 95%.",
        "asset_pool": "users",
    },
    {
        "source": "Entra ID",
        "severity": "Low",
        "title": "Novo Consentimento de Aplicativo OAuth Concedido",
        "description": "Usuário concedeu permissão Mail.Read para um aplicativo SaaS de terceiros.",
        "asset_pool": "users",
    },
    # AWS
    {
        "source": "AWS",
        "severity": "Critical",
        "title": "Login na Conta Root da AWS Sem MFA Físico",
        "description": "Conta root da AWS acessou o console a partir de um ASN desconhecido fora dos IPs corporativos.",
        "asset_pool": "aws",
    },
    {
        "source": "AWS",
        "severity": "Critical",
        "title": "Política Pública Aplicada em Bucket S3 de Produção",
        "description": "ACL do bucket alterada para liberar s3:GetObject para Principal '*' em dados classificados como Confidenciais.",
        "asset_pool": "aws",
    },
    {
        "source": "AWS",
        "severity": "High",
        "title": "GuardDuty: Credenciais IAM Exfiltradas",
        "description": "Credenciais temporárias de perfil de instância EC2 foram utilizadas a partir de um IP externo fora da AWS.",
        "asset_pool": "aws",
    },
    {
        "source": "AWS",
        "severity": "Medium",
        "title": "Security Group Abriu Porta 22 para 0.0.0.0/0",
        "description": "Regra de entrada SSH adicionada ao Security Group de produção sem restrição de bastion host.",
        "asset_pool": "aws",
    },
    {
        "source": "AWS",
        "severity": "Low",
        "title": "Configuração de Logs do CloudTrail Modificada",
        "description": "Validação de integridade de arquivos de log alterada em trilha de ambiente sandbox.",
        "asset_pool": "aws",
    },
    # Endpoint (EDR/AV)
    {
        "source": "Endpoint",
        "severity": "Critical",
        "title": "Tentativa de Dump de Memória do LSASS Bloqueada",
        "description": "EDR impediu um binário não assinado de acessar a memória do processo lsass.exe (MITRE T1003.001).",
        "asset_pool": "endpoints",
    },
    {
        "source": "Endpoint",
        "severity": "High",
        "title": "Execução de PowerShell Ofuscado via Macro do Office",
        "description": "winword.exe iniciou powershell.exe com -EncodedCommand tentando download externo.",
        "asset_pool": "endpoints",
    },
    {
        "source": "Endpoint",
        "severity": "High",
        "title": "Persistência Suspeita via Tarefa Agendada",
        "description": "Nova tarefa agendada criada apontando para executável em C:\\Users\\Public\\AppData.",
        "asset_pool": "endpoints",
    },
    {
        "source": "Endpoint",
        "severity": "Medium",
        "title": "Ferramenta Potencialmente Indesejada (Variante Mimikatz) em Quarentena",
        "description": "Antivírus colocou em quarentena um binário de extração de credenciais baixado na pasta Downloads.",
        "asset_pool": "endpoints",
    },
    {
        "source": "Endpoint",
        "severity": "Low",
        "title": "Sensor EDR Desatualizado Detectado",
        "description": "Estação operando com agente EDR duas versões abaixo da linha de base definida.",
        "asset_pool": "endpoints",
    },
    # VPN / Firewall
    {
        "source": "VPN/Firewall",
        "severity": "Critical",
        "title": "Assinatura de Exploração em SSL VPN Acionada",
        "description": "IPS de perímetro bloqueou payload HTTP malformado compatível com exploração de escrita fora dos limites em SSL VPN.",
        "asset_pool": "network",
    },
    {
        "source": "VPN/Firewall",
        "severity": "High",
        "title": "Padrão de Beaconing C2 para Domínio Recém-Registrado",
        "description": "Host interno estabeleceu conexões HTTPS periódicas a cada 60 segundos para domínio de baixa reputação.",
        "asset_pool": "network",
    },
    {
        "source": "VPN/Firewall",
        "severity": "Medium",
        "title": "Tentativa de Força Bruta no Gateway VPN",
        "description": "Mais de 300 falhas de autenticação SSL VPN observadas a partir de nó de saída Tor em 10 minutos.",
        "asset_pool": "network",
    },
    {
        "source": "VPN/Firewall",
        "severity": "Medium",
        "title": "Transferência de Saída Anômala em Porta Não Padrão",
        "description": "Upload de 4,2 GB realizado na porta TCP/8443 para serviço de armazenamento em nuvem não categorizado.",
        "asset_pool": "network",
    },
    {
        "source": "VPN/Firewall",
        "severity": "Low",
        "title": "Varredura de Portas Detectada na Interface DMZ",
        "description": "Scanner externo realizou sondagem nas portas TCP 21-443 na faixa pública da DMZ.",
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
