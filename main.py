"""
BASILISKO — Red Team Awareness Tool
=====================================
Uso EXCLUSIVO em ambientes com autorização formal.
Crime: Lei 12.737/2012 (Brasil) para uso não autorizado.

Kill switch: crie o diretório abaixo para parar IMEDIATAMENTE
  Windows : C:\\BASILISKO_STOP
  Linux   : /BASILISKO_STOP
"""
import sys
import logging
import argparse
from pathlib import Path
from datetime import datetime

from agent.killswitch    import check as killswitch_check, killswitch_path
from agent.authorization import request_authorization, AuthorizationError
from agent.reporter      import generate_report
from tools               import PortScanner, DefaultCredsTester, WebScanner, SMBScanner
from tools               import classify_host, correlate

# ── Logging ──────────────────────────────────────────────────────────────────
Path("logs").mkdir(exist_ok=True)
log_file = f"logs/basilisko_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(log_file, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("main")

# ── CLI ───────────────────────────────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(
        description="Basilisko — Red Team Awareness Tool"
    )
    p.add_argument("targets", nargs="+", help="IPs ou ranges (ex: 192.168.1.0/24)")
    p.add_argument("--operator", required=True, help="Nome do operador responsável")
    p.add_argument("--ports", default=None, help="Portas customizadas para scan")
    return p.parse_args()


# ── Conversor de resultados para findings normalizados ────────────────────────
def normalize_findings(raw: dict, target: str, host_type: dict | None = None) -> list[dict]:
    findings = []
    htype = (host_type or {}).get("type", "unknown")
    hlabel = (host_type or {}).get("label", "")

    # Portas abertas com serviços sensíveis
    for host, data in raw.get("hosts", {}).items():
        for port_info in data.get("ports", []):
            port    = port_info["port"]
            service = port_info.get("service", "")
            product = port_info.get("product", "")
            version = port_info.get("version", "")
            evidence = f"{product} {version}".strip() or service
            note = (
                "Banner identificável detectado — validar configuração e necessidade de exposição."
                if product else None
            )
            findings.append({
                "type":           "open_port",
                "target":         host,
                "port":           port,
                "service":        service,
                "host_type":      htype,
                "host_label":     hlabel,
                "severity":       _port_severity_ctx(port, service, htype),
                "evidence":       evidence,
                "impact":         _port_impact(port, service),
                "recommendation": _port_recommendation(port, service),
                "note":           note,
                "tool":           "port_scanner",
            })

    # Credenciais padrão
    for v in raw.get("vulnerable_services", []):
        findings.append({
            "type":           "default_credentials",
            "target":         v["host"],
            "port":           v["port"],
            "service":        v["service"],
            "host_type":      htype,
            "host_label":     hlabel,
            "severity":       "CRITICAL",
            "evidence":       f"Login com {v['username']}:{v['password']} bem-sucedido",
            "impact":         "Acesso não autorizado ao serviço sem força bruta",
            "recommendation": "Alterar credenciais padrão imediatamente",
            "note":           v.get("note"),
            "tool":           "default_creds",
        })

    # Web findings
    _web_recs = {
        "missing_security_headers": "Adicionar headers de segurança HTTP conforme OWASP Secure Headers Project.",
        "server_disclosure":        "Remover/ocultar header Server. Configurar no servidor web (nginx: server_tokens off; Apache: ServerTokens Prod).",
        "exposed_path":             "Remover ou proteger por autenticação. Bloquear acesso externo via firewall/ACL.",
        "sql_injection":            "Usar prepared statements / queries parametrizadas. Nunca concatenar input do usuário em SQL.",
        "cors_misconfiguration":    "Restringir Access-Control-Allow-Origin a origens conhecidas. Nunca usar '*' com credenciais.",
        "insecure_cookie":          "Definir flags HttpOnly, Secure e SameSite=Strict (ou Lax) em todos os cookies de sessão.",
    }
    for wf in raw.get("web_findings", []):
        findings.append({
            "type":           wf["type"],
            "target":         target,
            "service":        "HTTP/HTTPS",
            "severity":       wf.get("severity", "MEDIUM"),
            "evidence":       wf["evidence"],
            "impact":         wf["impact"],
            "recommendation": _web_recs.get(wf["type"], "Consultar OWASP Top 10 para remediação."),
            "tool":           "web_scanner",
        })

    # SMB findings
    for sf in raw.get("smb_findings", []):
        findings.append({
            "type":           sf["type"],
            "target":         target,
            "service":        "SMB",
            "severity":       sf["severity"],
            "evidence":       sf["evidence"],
            "impact":         sf["impact"],
            "recommendation": "Desabilitar SMBv1 e restringir acesso anônimo",
            "note":           sf.get("note"),
            "tool":           "smb_scanner",
        })

    return findings


def _port_severity_ctx(port: int, service: str, host_type: str) -> str:
    """Severidade ajustada pelo tipo de host — mesma porta pode ter risco diferente."""
    base = _port_severity(port, service)

    # Porta 80/443 num roteador = painel admin = HIGH (não LOW)
    if host_type == "router" and port in {80, 443, 8080, 8443}:
        return "HIGH"

    # Telnet em qualquer host = CRITICAL (não apenas HIGH)
    if port == 23:
        return "CRITICAL"

    # Banco de dados em servidor dedicado = HIGH; em estação de dev = MEDIUM
    db_ports = {1433, 3306, 5432, 6379, 9200, 27017}
    if port in db_ports:
        if host_type in ("linux_server", "nas"):
            return "HIGH"
        if host_type == "windows_pc":
            return "MEDIUM"  # Provavelmente ambiente de dev local

    # IoT com qualquer serviço exposto = pelo menos MEDIUM (dispositivos IoT raramente têm patch)
    if host_type == "iot" and base == "LOW":
        return "MEDIUM"

    return base


def _port_severity(port: int, service: str) -> str:
    # Protocolos de acesso remoto, compartilhamento e legados: alto risco por natureza do protocolo
    high_ports = {21, 23, 445, 3389, 5900, 5901, 5985, 5986}
    if port in high_ports:
        return "HIGH"

    # Bancos de dados expostos diretamente na rede: alto risco
    db_ports = {1433, 3306, 5432, 6379, 9200, 27017}
    if port in db_ports:
        return "HIGH"

    # Ferramentas de observabilidade/CI sem autenticação obrigatória: risco médio-alto
    mgmt_ports = {3000, 5601, 8161, 8888, 9090}
    if port in mgmt_ports:
        return "MEDIUM"

    # Serviços web: LOW — risco efetivo depende de conteúdo e autenticação, não da porta
    if service in ("http", "https") or port in {80, 443, 8080, 8443}:
        return "LOW"

    # SSH: MEDIUM — risco moderado, depende de configuração de autenticação
    if port == 22 or "ssh" in service:
        return "MEDIUM"

    # RPC/NetBIOS: LOW individualmente, risco aumenta em correlação com SMB
    if port in {135, 139} or service in ("msrpc", "netbios-ssn"):
        return "LOW"

    return "LOW"


def _port_impact(port: int, service: str) -> str:
    if port == 445 or service == "microsoft-ds":
        return (
            "SMB exposto permite enumeração de compartilhamentos, usuários e grupos sem "
            "autenticação prévia. Com credenciais válidas, possibilita acesso remoto e "
            "movimentação lateral entre hosts da rede."
        )
    if port == 139 or "netbios" in service:
        return (
            "NetBIOS exposto. Protocolo legado de resolução de nomes e compartilhamento. "
            "Em conjunto com SMB (445), amplia a superfície para enumeração passiva de recursos."
        )
    if port == 135 or "msrpc" in service:
        return (
            "RPC exposto. Usado pelo Windows para comunicação de serviços distribuídos. "
            "Em conjunto com SMB e NetBIOS, completa o perfil de host Windows com "
            "compartilhamento ativo."
        )
    if port == 21 or service == "ftp":
        return "FTP exposto. Protocolo sem criptografia — credenciais e dados trafegam em texto claro."
    if port == 23 or service == "telnet":
        return "Telnet exposto. Protocolo legado sem criptografia — credenciais transmitidas em texto claro."
    if port == 3389 or service in ("rdp", "ms-wbt-server"):
        return "RDP exposto. Serviço de acesso remoto ao desktop, sujeito a brute force e ataques de autenticação."
    if port in {5900, 5901} or service == "vnc":
        return "VNC exposto. Acesso remoto gráfico — sujeito a autenticação fraca e sniffing."
    if port in {5985, 5986} or "winrm" in service:
        return "WinRM exposto. Gerenciamento remoto Windows via HTTP/HTTPS — alvo comum em movimentação lateral."
    if port == 22 or "ssh" in service:
        return "SSH exposto. Risco depende da configuração de autenticação (chaves vs. senha, acesso root)."
    if port == 1433 or service == "mssql":
        return "MS SQL Server exposto. Banco de dados diretamente acessível na rede — risco de acesso não autorizado a dados."
    if port == 3306 or service == "mysql":
        return "MySQL exposto. Banco de dados diretamente acessível na rede — verifique autenticação e necessidade de exposição."
    if port == 5432 or service == "postgresql":
        return "PostgreSQL exposto. Banco de dados diretamente acessível na rede — verifique pg_hba.conf e exposição de rede."
    if port == 6379 or service == "redis":
        return "Redis exposto. Frequentemente sem autenticação por padrão — risco de leitura/escrita de dados em cache e chaves de sessão."
    if port == 9200 or service == "elasticsearch":
        return "Elasticsearch exposto. Sem autenticação por padrão em versões antigas — todos os dados indexados podem ser lidos/deletados."
    if port == 27017 or service == "mongodb":
        return "MongoDB exposto. Versões antigas sem autenticação por padrão — todos os dados podem ser lidos sem credenciais."
    if port == 3000 or service == "grafana":
        return "Grafana exposto. Painel de métricas — credenciais padrão admin/admin muito comuns."
    if port == 5601 or service == "kibana":
        return "Kibana exposto. Interface de Elasticsearch — acesso a todos os dados indexados."
    if port == 8888 or service == "jupyter":
        return "Jupyter Notebook exposto. Permite execução de código arbitrário no servidor."
    if port == 9090 or service == "prometheus":
        return "Prometheus exposto. Dados de métricas internas e configuração de targets visíveis."
    if port == 8161 or service == "activemq":
        return "ActiveMQ exposto. Console de administração — credenciais padrão admin/admin comuns."
    if service in ("http", "https") or port in {80, 443, 8080, 8443, 8888}:
        return (
            "Serviço web exposto. Risco efetivo depende de autenticação, conteúdo servido "
            "e versão do servidor — requer revisão manual."
        )
    return f"Serviço '{service}' exposto na porta {port}. Identificar propósito e avaliar necessidade de exposição."


def _port_recommendation(port: int, service: str) -> str:
    if port == 445 or service == "microsoft-ds":
        return (
            "Restringir porta 445 por firewall para hosts sem necessidade de compartilhamento. "
            "Desabilitar SMBv1. Auditar compartilhamentos e permissões."
        )
    if port == 139 or "netbios" in service:
        return "Desabilitar NetBIOS sobre TCP/IP se não necessário. Restringir por firewall."
    if port == 135 or "msrpc" in service:
        return "Restringir porta 135 por firewall. Permitir apenas tráfego interno necessário."
    if port == 21 or service == "ftp":
        return "Substituir por SFTP ou SCP. Desabilitar FTP se não houver necessidade explícita."
    if port == 23 or service == "telnet":
        return "Desabilitar Telnet. Utilizar SSH com autenticação por chave."
    if port == 3389 or service in ("rdp", "ms-wbt-server"):
        return "Restringir acesso RDP por IP. Ativar NLA. Exigir VPN como pré-requisito."
    if port in {5900, 5901} or service == "vnc":
        return "Desabilitar VNC ou tunelizar via SSH. Garantir autenticação por senha forte."
    if port in {5985, 5986} or "winrm" in service:
        return "Restringir WinRM por IP e política. Desabilitar se não utilizado para administração remota."
    if port == 22 or "ssh" in service:
        return "Desabilitar autenticação por senha. Usar chaves SSH. Restringir usuários permitidos."
    if port == 1433 or service == "mssql":
        return "Restringir acesso ao MSSQL por firewall. Desabilitar sa com senha em branco. Usar autenticação Windows."
    if port == 3306 or service == "mysql":
        return "Restringir bind-address para 127.0.0.1 se não houver necessidade de acesso remoto. Remover usuário root sem senha."
    if port == 5432 or service == "postgresql":
        return "Configurar pg_hba.conf para aceitar conexões apenas de IPs autorizados. Desabilitar acesso remoto do superuser."
    if port == 6379 or service == "redis":
        return "Configurar 'requirepass' com senha forte. Fazer bind apenas em 127.0.0.1. Desabilitar comandos perigosos (FLUSHALL, CONFIG)."
    if port == 9200 or service == "elasticsearch":
        return "Habilitar X-Pack Security. Configurar autenticação. Restringir acesso por firewall."
    if port == 27017 or service == "mongodb":
        return "Habilitar '--auth'. Criar usuários com senhas fortes. Fazer bind apenas em 127.0.0.1 ou rede interna."
    if port == 3000 or service == "grafana":
        return "Alterar credenciais padrão admin/admin. Restringir acesso por IP. Habilitar HTTPS."
    if port == 5601 or service == "kibana":
        return "Habilitar autenticação no Elasticsearch. Restringir Kibana por IP ou VPN."
    if port == 8888 or service == "jupyter":
        return "Configurar senha/token obrigatório. Fazer bind apenas em 127.0.0.1. Nunca expor publicamente sem autenticação."
    if port == 9090 or service == "prometheus":
        return "Adicionar autenticação básica via reverse proxy (nginx). Restringir acesso por IP."
    if port == 8161 or service == "activemq":
        return "Alterar credenciais padrão admin/admin. Restringir acesso ao console por IP ou VPN."
    if service in ("http", "https") or port in {80, 443, 8080, 8443, 8888}:
        return (
            "Verificar se o serviço requer exposição. Se for painel administrativo, "
            "garantir autenticação e acesso restrito por IP."
        )
    return f"Identificar propósito do serviço na porta {port}. Bloquear se não necessário."


# ── Pipeline principal ────────────────────────────────────────────────────────
def run(targets: list[str], operator: str, custom_ports: str | None):
    killswitch_check()

    print(f"\n[KILL SWITCH] Para parar: crie o diretório '{killswitch_path()}'\n")

    # 1. Autorização obrigatória
    try:
        auth = request_authorization(targets, operator)
    except AuthorizationError as e:
        print(f"\n{e}")
        sys.exit(1)

    all_findings = []
    host_types   = {}  # {ip: {"type": ..., "label": ..., "confidence": ...}}
    scanner      = PortScanner()
    creds_tester = DefaultCredsTester()
    web_scanner  = WebScanner()
    smb_scanner  = SMBScanner()

    for target in targets:
        killswitch_check()
        log.info(f"=== Starting scan: {target} ===")
        print(f"\n[SCAN] Alvo: {target}")

        # Phase 1a: Port scan
        print("  [1/5] Port scan...")
        scan_kwargs = {"ports": custom_ports} if custom_ports else {}
        port_results = scanner.run(target, **scan_kwargs)

        # Classifica tipo de cada host descoberto
        for host, host_data in port_results.get("hosts", {}).items():
            htype = classify_host(host, host_data.get("ports", []))
            host_types[host] = htype
            log.info(f"  Host {host} classificado como: {htype['label']} (confiança: {htype['confidence']})")
            print(f"    → {host}: {htype['label']}")

        all_findings += normalize_findings(port_results, target,
                                           host_type=host_types.get(target))

        open_ports = []
        for host_data in port_results.get("hosts", {}).values():
            open_ports += [p["port"] for p in host_data.get("ports", [])]

        # Phase 1b: Default credentials
        killswitch_check()
        if open_ports:
            print("  [2/5] Testando credenciais padrão...")
            creds_results = creds_tester.run(target, open_ports=open_ports)
            all_findings += normalize_findings(creds_results, target,
                                               host_type=host_types.get(target))

        # Phase 1c: Web scan
        killswitch_check()
        web_ports = [p for p in open_ports if p in (80, 443, 8080, 8443, 8888)]
        if web_ports:
            print(f"  [3/5] Web scan em {len(web_ports)} porta(s)...")
            for wp in web_ports:
                killswitch_check()
                web_results = web_scanner.run(target, port=wp)
                all_findings += normalize_findings(web_results, target,
                                                   host_type=host_types.get(target))
        else:
            print("  [3/5] Nenhuma porta web encontrada, pulando.")

        # Phase 1d: SMB scan
        killswitch_check()
        if 445 in open_ports or 139 in open_ports:
            print("  [4/5] SMB scan...")
            smb_results = smb_scanner.run(target)
            all_findings += normalize_findings(smb_results, target,
                                               host_type=host_types.get(target))
        else:
            print("  [4/5] SMB não detectado, pulando.")

    # Phase 2: Correlação entre findings
    killswitch_check()
    print("\n  [5/5] Correlacionando findings...")
    attack_vectors = correlate(all_findings, host_types)
    log.info(f"Correlação: {len(attack_vectors)} vetores de ataque identificados")

    # Relatório final
    killswitch_check()
    generate_report(all_findings, auth, attack_vectors=attack_vectors, host_types=host_types)

    print(f"\n[DONE] {len(all_findings)} findings | {len(attack_vectors)} vetores de ataque | Log: {log_file}")


# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    args = parse_args()
    run(
        targets      = args.targets,
        operator     = args.operator,
        custom_ports = args.ports,
    )
