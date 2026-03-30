"""
Autorização obrigatória antes de qualquer operação.
Sem confirmação explícita, o agente não inicia.
"""
import hashlib
import json
import os
from datetime import datetime
from pathlib import Path


AUTH_LOG = Path("auth_log.json")


class AuthorizationError(Exception):
    pass


def request_authorization(targets: list[str], operator: str) -> dict:
    """
    Exibe termo de uso e exige confirmação explícita.
    Retorna dict com dados da autorização ou levanta AuthorizationError.
    """
    print("\n" + "=" * 70)
    print("  BASILISKO — RED TEAM AWARENESS TOOL")
    print("=" * 70)
    print("\nEsta ferramenta realiza varreduras de segurança ofensivas.")
    print("USO NÃO AUTORIZADO É CRIME (Lei 12.737/2012 — Brasil).\n")
    print("ALVOS DECLARADOS:")
    for t in targets:
        print(f"  • {t}")
    print(f"\nOPERADOR: {operator}")
    print(f"DATA/HORA: {datetime.now().isoformat()}")
    print("\nAo continuar você declara:")
    print("  [1] Possui autorização formal e escrita dos responsáveis pelos alvos")
    print("  [2] A operação é para fins de segurança defensiva / awareness")
    print("  [3] Está ciente que logs completos serão gerados")
    print("  [4] Esta ferramenta NÃO exfiltra dados reais fora do ambiente")
    print()

    confirmation = input(
        "Digite AUTORIZO para confirmar ou qualquer outra coisa para cancelar: "
    ).strip()

    if confirmation != "AUTORIZO":
        raise AuthorizationError("Operação cancelada — autorização não confirmada.")

    auth_record = {
        "operator":  operator,
        "targets":   targets,
        "timestamp": datetime.now().isoformat(),
        "hash":      hashlib.sha256(
            f"{operator}{''.join(sorted(targets))}{datetime.now().date()}".encode()
        ).hexdigest()[:16],
    }

    # Persiste log de autorização
    history = []
    if AUTH_LOG.exists():
        try:
            history = json.loads(AUTH_LOG.read_text())
        except Exception:
            history = []
    history.append(auth_record)
    AUTH_LOG.write_text(json.dumps(history, indent=2))

    print(f"\n[OK] Autorização registrada — ID {auth_record['hash']}\n")
    return auth_record


def verify_target_in_scope(target: str, authorized_targets: list[str]) -> bool:
    """Verifica se o alvo ainda está dentro do escopo autorizado."""
    return any(target.startswith(t) or t in target for t in authorized_targets)
