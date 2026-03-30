"""Geração do relatório final em Markdown e texto."""
import json
import logging
from datetime import datetime
from pathlib import Path

log = logging.getLogger("reporter")

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def generate_report(
    findings: list[dict],
    auth_record: dict,
    output_dir: Path = Path("reports"),
    attack_vectors: list[dict] | None = None,
    host_types: dict[str, dict] | None = None,
) -> Path:
    output_dir.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = output_dir / f"basilisko_report_{ts}.md"

    attack_vectors = attack_vectors or []
    host_types     = host_types or {}

    sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "INFO"), 99))

    counts = {}
    for f in sorted_findings:
        sev = f.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1

    vec_counts = {}
    for v in attack_vectors:
        sev = v.get("severity", "INFO")
        vec_counts[sev] = vec_counts.get(sev, 0) + 1

    lines = [
        "# BASILISKO — Relatório de Awareness de Segurança",
        "",
        f"**Data:** {datetime.now().strftime('%d/%m/%Y %H:%M')}",
        f"**Operador:** {auth_record.get('operator', '?')}",
        f"**ID de Autorização:** {auth_record.get('hash', '?')}",
        f"**Alvos:** {', '.join(auth_record.get('targets', []))}",
        "",
        "> ⚠️ Este relatório foi gerado por exercício de red team AUTORIZADO.",
        "> Uso não autorizado desta ferramenta é crime (Lei 12.737/2012).",
        "",
        "---",
        "",
        "## Resumo Executivo",
        "",
        f"Total de findings: **{len(sorted_findings)}**",
        f"Vetores de ataque identificados: **{len(attack_vectors)}**",
        "",
    ]

    # Inventário de hosts
    if host_types:
        lines += [
            "### Inventário de Hosts",
            "",
            "| Host | Tipo | Confiança |",
            "|------|------|-----------|",
        ]
        for host, ht in sorted(host_types.items()):
            lines.append(f"| `{host}` | {ht['label']} | {ht['confidence']} |")
        lines.append("")

    lines += [
        "### Findings por Severidade",
        "",
        "| Severidade | Findings | Vetores |",
        "|------------|---------|---------|",
    ]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        c = counts.get(sev, 0)
        v = vec_counts.get(sev, 0)
        if c or v:
            lines.append(f"| {sev} | {c} | {v} |")

    # ── Vetores de ataque compostos ──────────────────────────────────────────
    if attack_vectors:
        lines += ["", "---", "", "## Vetores de Ataque", ""]
        lines.append(
            "> Vetores são combinações de findings que formam um caminho de ataque real. "
            "Priorize a correção destes antes dos findings individuais."
        )
        lines.append("")

        sorted_vectors = sorted(attack_vectors,
                                key=lambda v: SEVERITY_ORDER.get(v.get("severity", "INFO"), 99))
        for i, v in enumerate(sorted_vectors, 1):
            host_list = ", ".join(f"`{h}`" for h in v.get("hosts", []))
            lines += [
                f"### V{i}. [{v['severity']}] {v['title']}",
                "",
                f"**Hosts afetados:** {host_list}",
                "",
                f"**Descrição:** {v['description']}",
                "",
                f"**Remediação:** {v['remediation']}",
                "",
            ]

    # ── Findings individuais ─────────────────────────────────────────────────
    lines += ["---", "", "## Findings Detalhados", ""]

    for i, f in enumerate(sorted_findings, 1):
        host_label = f.get("host_label", "")
        host_str   = f"`{f.get('target', f.get('host', '?'))}`"
        if host_label:
            host_str += f" ({host_label})"

        lines += [
            f"### {i}. [{f.get('severity','?')}] {f.get('type','?')}",
            "",
            f"**Alvo:** {host_str}"
            + (f":`{f.get('port','')}`" if f.get("port") else ""),
            f"**Serviço:** {f.get('service', '—')}",
            "",
            f"**Evidência:**",
            f"> {f.get('evidence', '—')}",
            "",
            f"**Impacto real:** {f.get('impact', '—')}",
            f"**Recomendação:** {f.get('recommendation', 'Ver documentação de hardening')}",
            "",
        ]
        if f.get("note"):
            lines.append(f"*Nota: {f['note']}*")
            lines.append("")

    lines += [
        "---",
        "",
        "## Observações",
        "",
        "- Nenhum dado foi extraído dos sistemas alvo",
        "- Nenhuma modificação foi realizada nos sistemas alvo",
        "- Todos os acessos foram apenas de leitura/detecção",
        "- Log completo disponível para auditoria",
    ]

    report_path.write_text("\n".join(lines), encoding="utf-8")
    log.info(f"Report saved: {report_path}")
    print(f"\n[RELATÓRIO] Salvo em: {report_path.resolve()}")
    return report_path
