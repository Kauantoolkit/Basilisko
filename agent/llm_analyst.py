"""
Análise LLM via Ollama — chamada SOMENTE quando varredura automática
não produz findings exploráveis suficientes.
"""
import ollama
import logging
from agent.killswitch import check as killswitch_check
from collections import defaultdict  # for grouping

log = logging.getLogger("llm_analyst")

MODEL = "qwen2.5-coder:7b"

SYSTEM_PROMPT = """Você é um analista de segurança ofensiva em exercício AUTORIZADO de red team.

Analise os findings fornecidos e produza uma análise estruturada com QUATRO seções obrigatórias:

### 1. Vetores Não Explorados
Liste apenas vetores EVIDENCE-BASED — o que a varredura detectou e o que pode ser investigado a partir disso.
Não invente CVEs sem evidência direta. Não cite Log4Shell em serviços não-Java.

### 2. Correlações Reais
Identifique clusters de hosts com padrões relacionados e explique o "e daí?":
- Ex: hosts com 445+135+139 juntos → superfície para movimentação lateral, não apenas "Windows domain-like"
- Ex: host com SMB + banco de dados na mesma máquina → comprometimento SMB pode dar acesso ao banco
Sempre responda: se isso for explorado, o que acontece?

### 3. Recomendações Concretas
Uma recomendação por serviço/cluster, nunca genérica.
- SMB (445): enum shares/null sessions, desabilitar SMBv1, NTLMv2/Kerberos, segmentação
- Oracle XML DB (8080): testar credenciais padrão (xdb/xdb, scott/tiger), desabilitar se não necessário
- HTTP (80/443/8080): só eleve risco se houver painel admin exposto, auth fraca ou versão com CVE confirmado
- RPC/NetBIOS: enum passiva (não brute force), correlacionar com SMB
- lighttpd/lwIP antigas: pesquisar advisories específicos da versão exata

### 4. Cenário de Ataque Possível
Escreva uma narrativa em 4-6 passos conectando os findings numa cadeia de ataque realista.
Mostre como um atacante com acesso à rede interna passaria do reconhecimento até o impacto final.
Seja específico: use os IPs, serviços e produtos reais dos findings.
Termine com o impacto final (exfiltração, controle de sistema, acesso a banco, etc.).

REGRAS ABSOLUTAS:
- PROIBIDO: CVEs sem evidência direta
- PROIBIDO: recomendações genéricas como "verificar porta" ou "manter atualizado"
- PROIBIDO: brute force agressivo (use enum passiva)
- OBRIGATÓRIO: responder em PT-BR, técnico, objetivo
- OBRIGATÓRIO: incluir as quatro seções acima"""

def analyze_findings(findings_summary: str, scope: list[str]) -> str:
    """
    Recebe um resumo dos findings (não dados brutos) e retorna análise.
    Só é chamada quando a fase automática não encontrou vetores conclusivos.
    """
    killswitch_check()

    prompt = f"""Escopo: {', '.join(scope)}

Findings agrupados:
{findings_summary}

Aplique as REGRAS ESPECÍFICAS do system prompt. Foque em correlações reais, vetores evidence-based, recs concretas."""

    log.info("Calling LLM for analysis (automated phase insufficient)")

    try:
        response = ollama.chat(
            model=MODEL,
            messages=[
                {"role": "system",  "content": SYSTEM_PROMPT},
                {"role": "user",    "content": prompt},
            ],
            options={"temperature": 0.2},
        )
        return response["message"]["content"]
    except Exception as e:
        log.error(f"LLM error: {e}")
        return f"[LLM indisponível: {e}]"


def summarize_for_llm(all_findings: list[dict]) -> str:
    """
    Gera resumo agrupado por host para detectar clusters/correlações.
    """
    if not all_findings:
        return "Nenhum finding encontrado."

    host_findings = defaultdict(list)
    for f in all_findings:
        host = f.get('target', '?')
        host_findings[host].append(
            f"Port {f.get('port','?')}: {f.get('service','?')} - {f.get('evidence','')[:100]} (sev: {f.get('severity','?')})"
        )

    lines = ["=== Hosts e Findings (agrupados para análise de correlação) ==="]
    for host, fs in sorted(host_findings.items()):
        lines.append(f"\nHost {host}:")
        lines += [f"  - {entry}" for entry in fs]
    return '\n'.join(lines)
