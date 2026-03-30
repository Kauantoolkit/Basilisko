"""
Varredura de compartilhamentos SMB/Windows.
Lista o que está acessível — NÃO copia nem lê arquivos.
"""
import subprocess
import logging
import re
from .base import BaseTool

log = logging.getLogger("smb_scanner")


def _run_cmd(cmd: list, timeout: int = 15) -> tuple[str, str]:
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout, result.stderr
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return "", str(e)


class SMBScanner(BaseTool):
    name = "smb_scanner"

    def _run(self, target: str, **kwargs) -> dict:
        findings = []

        # Tenta acesso anônimo a shares
        stdout, stderr = _run_cmd(["net", "view", f"\\\\{target}", "/all"])
        if stdout and "Share name" in stdout or "Sharename" in stdout.lower():
            shares = re.findall(r"^(\S+)\s+Disk", stdout, re.MULTILINE)
            if shares:
                findings.append({
                    "type":     "smb_anonymous_shares",
                    "evidence": f"Shares acessíveis anonimamente: {', '.join(shares)}",
                    "severity": "HIGH",
                    "impact":   "Leitura/escrita de arquivos corporativos sem autenticação",
                    "shares":   shares,
                    # NOTE: Não acessamos o conteúdo dos shares
                    "note":     "Apenas listagem — nenhum arquivo foi lido ou copiado",
                })

        # Detecta versão SMBv1 (protocolo vulnerável — EternalBlue)
        stdout2, _ = _run_cmd(["nmap", "-p", "445", "--script", "smb-protocols", target])
        if "SMBv1" in stdout2 or "smb1" in stdout2.lower():
            findings.append({
                "type":     "smb_v1_enabled",
                "evidence": "SMBv1 ativo no host",
                "severity": "CRITICAL",
                "impact":   "Vulnerável a EternalBlue (MS17-010) — WannaCry/NotPetya",
            })

        return {"smb_findings": findings}
