"""
Correlaciona findings para identificar vetores de ataque compostos.
Opera após todos os scanners terminarem — não faz requisições de rede.
"""
import logging

log = logging.getLogger("correlator")


def correlate(findings: list[dict], host_types: dict[str, dict]) -> list[dict]:
    """
    findings     : lista normalizada de findings (dicts)
    host_types   : {ip: {"type": ..., "label": ..., "confidence": ...}}
    Retorna lista de vetores de ataque compostos.
    """
    vectors = []

    # Agrupa findings por host
    by_host: dict[str, list[dict]] = {}
    for f in findings:
        host = f.get("target", "?")
        by_host.setdefault(host, []).append(f)

    # ── Vetores por host individual ───────────────────────────────────────────
    for host, host_findings in by_host.items():
        htype = host_types.get(host, {}).get("type", "unknown")
        hlabel = host_types.get(host, {}).get("label", host)
        types  = {f["type"] for f in host_findings}
        ports  = {f["port"] for f in host_findings if f.get("port")}
        sevs   = {f["severity"] for f in host_findings}

        # Roteador com painel HTTP sem HTTPS
        if htype == "router" and 80 in ports and 443 not in ports:
            vectors.append(_vector(
                title       = f"Painel administrativo do roteador sem HTTPS ({host})",
                severity    = "HIGH",
                hosts       = [host],
                description = (
                    f"{hlabel} ({host}) expõe o painel de administração apenas via HTTP. "
                    "Um atacante na mesma rede pode interceptar credenciais de acesso ao roteador "
                    "via sniffing passivo (ARP, etc.), comprometendo a configuração de toda a rede."
                ),
                remediation = "Habilitar HTTPS no painel do roteador. Desabilitar acesso HTTP ao admin. "
                              "Alterar credenciais padrão.",
            ))

        # Credencial padrão encontrada
        if "default_credentials" in types:
            cred_findings = [f for f in host_findings if f["type"] == "default_credentials"]
            services = [f["service"] for f in cred_findings]
            vectors.append(_vector(
                title       = f"Acesso com credencial padrão confirmado ({host})",
                severity    = "CRITICAL",
                hosts       = [host],
                description = (
                    f"{hlabel} ({host}) aceita login com credenciais padrão nos serviços: "
                    f"{', '.join(services)}. Isso representa acesso direto ao sistema sem qualquer "
                    "necessidade de força bruta — qualquer atacante com conhecimento básico pode entrar."
                ),
                remediation = "Alterar credenciais imediatamente. Revisar política de senha para todos os serviços.",
            ))

        # Telnet ativo em qualquer host
        if 23 in ports:
            vectors.append(_vector(
                title       = f"Protocolo Telnet ativo — transmissão sem criptografia ({host})",
                severity    = "CRITICAL",
                hosts       = [host],
                description = (
                    f"{hlabel} ({host}) expõe Telnet (porta 23). Todo o tráfego, incluindo "
                    "credenciais de autenticação, trafega em texto puro. Um atacante na mesma "
                    "rede captura credenciais com sniffing passivo em segundos."
                ),
                remediation = "Desabilitar Telnet. Usar SSH com autenticação por chave.",
            ))

        # SMB + sem credencial mas shares anônimos
        if "smb_anonymous_shares" in types:
            vectors.append(_vector(
                title       = f"Compartilhamento de arquivo acessível sem autenticação ({host})",
                severity    = "HIGH",
                hosts       = [host],
                description = (
                    f"{hlabel} ({host}) permite acesso a compartilhamentos SMB sem credenciais. "
                    "Arquivos corporativos, backups ou configurações podem ser lidos e modificados "
                    "por qualquer máquina na mesma rede."
                ),
                remediation = "Remover acesso anônimo a shares. Exigir autenticação em todos os compartilhamentos SMB.",
            ))

        # SMBv1 + portas Windows abertas = EternalBlue
        if "smb_v1_enabled" in types and open_port_nums_for(host_findings) & {445}:
            vectors.append(_vector(
                title       = f"Vetor EternalBlue detectado ({host})",
                severity    = "CRITICAL",
                hosts       = [host],
                description = (
                    f"{hlabel} ({host}) combina SMBv1 ativo com porta 445 exposta. "
                    "Este é o vetor exato explorado pelo WannaCry e NotPetya (MS17-010/EternalBlue). "
                    "Exploração resulta em execução remota de código sem autenticação."
                ),
                remediation = "Desabilitar SMBv1 imediatamente via PowerShell: "
                              "`Set-SmbServerConfiguration -EnableSMB1Protocol $false`. "
                              "Aplicar patch MS17-010.",
            ))

        # RDP exposto publicamente (não localhost)
        if 3389 in ports and host not in ("127.0.0.1", "localhost"):
            vectors.append(_vector(
                title       = f"RDP exposto na rede ({host})",
                severity    = "HIGH",
                hosts       = [host],
                description = (
                    f"{hlabel} ({host}) expõe RDP (porta 3389) diretamente na rede. "
                    "RDP é o serviço mais atacado por brute force e credential stuffing na internet. "
                    "Mesmo em rede interna, facilita movimentação lateral após comprometimento inicial."
                ),
                remediation = "Restringir RDP por IP via firewall. Exigir VPN como pré-requisito. "
                              "Habilitar NLA (Network Level Authentication).",
            ))

        # Banco de dados exposto na rede
        db_ports = open_port_nums_for(host_findings) & {1433, 3306, 5432, 6379, 9200, 27017}
        if db_ports:
            db_names = {1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL",
                        6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}
            names = [db_names[p] for p in db_ports if p in db_names]
            vectors.append(_vector(
                title       = f"Banco de dados diretamente acessível na rede ({host})",
                severity    = "HIGH",
                hosts       = [host],
                description = (
                    f"{hlabel} ({host}) expõe {', '.join(names)} diretamente na rede, "
                    "sem camada de aplicação intermediária. Banco de dados não deve ser acessível "
                    "diretamente — apenas pela aplicação no mesmo host ou rede interna restrita."
                ),
                remediation = "Restringir bind do banco para 127.0.0.1 ou rede de aplicação. "
                              "Bloquear portas de banco no firewall.",
            ))

        # Web app com múltiplos findings críticos
        critical_web = [f for f in host_findings
                        if f.get("tool") == "web_scanner" and f.get("severity") in ("CRITICAL", "HIGH")]
        if len(critical_web) >= 2:
            vectors.append(_vector(
                title       = f"Superfície web com múltiplas exposições críticas ({host})",
                severity    = "HIGH",
                hosts       = [host],
                description = (
                    f"{hlabel} ({host}) apresenta {len(critical_web)} findings críticos/altos "
                    f"no serviço web: {', '.join(set(f['type'] for f in critical_web))}. "
                    "A combinação aumenta o risco real além da soma das partes individuais."
                ),
                remediation = "Priorizar revisão deste host. Corrigir cada finding individualmente "
                              "conforme as recomendações detalhadas acima.",
            ))

    # ── Vetores entre múltiplos hosts ────────────────────────────────────────
    smb_hosts = [
        h for h, hf in by_host.items()
        if any(f.get("port") == 445 for f in hf)
    ]
    if len(smb_hosts) >= 2:
        vectors.append(_vector(
            title       = f"Múltiplos hosts com SMB exposto — risco de movimentação lateral",
            severity    = "HIGH",
            hosts       = smb_hosts,
            description = (
                f"{len(smb_hosts)} hosts na rede expõem SMB (porta 445): "
                f"{', '.join(smb_hosts)}. "
                "Se um único host for comprometido (via credential stuffing, phishing ou exploit), "
                "o atacante pode se mover lateralmente para os demais sem sair da rede interna."
            ),
            remediation = "Segmentar rede por VLANs. Restringir SMB apenas entre hosts que precisam "
                          "se comunicar. Implementar firewall interno entre segmentos.",
        ))

    # Hosts com Telnet + hosts com credencial padrão = comprometimento em cascata
    telnet_hosts = [h for h, hf in by_host.items() if any(f.get("port") == 23 for f in hf)]
    cred_hosts   = [h for h, hf in by_host.items()
                    if any(f["type"] == "default_credentials" for f in hf)]
    if telnet_hosts and cred_hosts:
        combined = list(set(telnet_hosts + cred_hosts))
        vectors.append(_vector(
            title       = "Combinação Telnet + credencial padrão — comprometimento de rede trivial",
            severity    = "CRITICAL",
            hosts       = combined,
            description = (
                "A rede combina hosts com Telnet ativo e hosts com credenciais padrão. "
                "Um atacante pode: (1) capturar credenciais via sniffing no Telnet, "
                "(2) reutilizá-las nos demais serviços com credential stuffing, "
                "(3) comprometer múltiplos hosts sem ferramentas especializadas."
            ),
            remediation = "Desabilitar Telnet em todos os hosts. Alterar credenciais padrão. "
                          "Implementar 2FA onde possível.",
        ))

    log.info(f"Correlator: {len(vectors)} vetores identificados")
    return vectors


def open_port_nums_for(host_findings: list[dict]) -> set[int]:
    return {f["port"] for f in host_findings if f.get("port")}


def _vector(title: str, severity: str, hosts: list[str],
            description: str, remediation: str) -> dict:
    return {
        "title":       title,
        "severity":    severity,
        "hosts":       hosts,
        "description": description,
        "remediation": remediation,
    }
