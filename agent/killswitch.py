"""
Kill switch - verifica antes de QUALQUER acao.

Criar o diretorio abaixo encerra o agente imediatamente:
  Windows : C:/BASILISKO_STOP
  Linux   : /BASILISKO_STOP
"""
import os
import sys
import platform
import logging
from datetime import datetime

KILLSWITCH_WIN   = r"C:\BASILISKO_STOP"
KILLSWITCH_LINUX = "/BASILISKO_STOP"

log = logging.getLogger("killswitch")


def killswitch_path() -> str:
    return KILLSWITCH_WIN if platform.system() == "Windows" else KILLSWITCH_LINUX


def is_active() -> bool:
    return os.path.isdir(killswitch_path())


def check():
    """Chama antes de qualquer operação. Encerra se kill switch ativo."""
    if is_active():
        log.warning(
            f"[KILLSWITCH] Diretório '{killswitch_path()}' detectado em "
            f"{datetime.now().isoformat()}. Encerrando imediatamente."
        )
        print(f"\n[BASILISKO] KILL SWITCH ATIVADO — {killswitch_path()}")
        print("[BASILISKO] Todas as operações foram encerradas.\n")
        sys.exit(0)
