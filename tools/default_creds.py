"""
Testa credenciais padrão em serviços comuns.
NÃO extrai dados — apenas verifica se o login é possível.
"""
import socket
import ftplib
import logging
from .base import BaseTool

log = logging.getLogger("default_creds")

# Credenciais padrão mais comuns encontradas em ambientes corporativos
DEFAULT_CREDENTIALS = [
    ("admin",         "admin"),
    ("admin",         ""),
    ("admin",         "password"),
    ("admin",         "1234"),
    ("admin",         "admin123"),
    ("admin",         "123456"),
    ("root",          "root"),
    ("root",          ""),
    ("root",          "toor"),
    ("root",          "password"),
    ("user",          "user"),
    ("user",          "password"),
    ("guest",         "guest"),
    ("guest",         ""),
    ("test",          "test"),
    ("test",          "test123"),
    ("administrator", "administrator"),
    ("administrator", "password"),
    ("administrator", ""),
    ("sa",            ""),          # MSSQL system admin
    ("sa",            "sa"),
    ("postgres",      "postgres"),  # PostgreSQL padrão
    ("postgres",      ""),
    ("oracle",        "oracle"),
    ("jenkins",       "jenkins"),
    ("deploy",        "deploy"),
]


def _test_ftp(host: str, port: int, user: str, password: str) -> bool:
    try:
        ftp = ftplib.FTP()
        ftp.connect(host, port, timeout=5)
        ftp.login(user, password)
        ftp.quit()
        return True
    except Exception:
        return False


def _test_ssh(host: str, port: int, user: str, password: str) -> bool:
    try:
        import paramiko
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(host, port=port, username=user, password=password, timeout=5)
        client.close()
        return True
    except ImportError:
        log.debug("paramiko not installed, skipping SSH test")
        return False
    except Exception:
        return False


def _test_http_basic(host: str, port: int, user: str, password: str) -> bool:
    import requests
    from requests.auth import HTTPBasicAuth
    try:
        proto = "https" if port in (443, 8443) else "http"
        r = requests.get(
            f"{proto}://{host}:{port}/",
            auth=HTTPBasicAuth(user, password),
            timeout=5,
            verify=False,
        )
        return r.status_code not in (401, 403)
    except Exception:
        return False


def _test_mysql(host: str, port: int, user: str, password: str) -> bool:
    try:
        import pymysql
        conn = pymysql.connect(
            host=host, port=port, user=user, password=password,
            connect_timeout=5, read_timeout=5,
        )
        conn.close()
        return True
    except ImportError:
        log.debug("pymysql não instalado, pulando teste MySQL")
        return False
    except Exception:
        return False


def _test_postgresql(host: str, port: int, user: str, password: str) -> bool:
    try:
        import psycopg2
        conn = psycopg2.connect(
            host=host, port=port, user=user, password=password,
            connect_timeout=5, dbname="postgres",
        )
        conn.close()
        return True
    except ImportError:
        log.debug("psycopg2 não instalado, pulando teste PostgreSQL")
        return False
    except Exception:
        return False


def _test_redis(host: str, port: int, user: str, password: str) -> bool:
    """Redis sem autenticação (AUTH vazio) ou com senha padrão."""
    try:
        import socket
        with socket.create_connection((host, port), timeout=5) as s:
            # Testa acesso sem senha (PING direto)
            if password == "":
                s.sendall(b"PING\r\n")
            else:
                cmd = f"AUTH {password}\r\n".encode()
                s.sendall(cmd)
                resp = s.recv(64).decode(errors="replace")
                if "+OK" not in resp:
                    return False
                s.sendall(b"PING\r\n")
            resp = s.recv(64).decode(errors="replace")
            return "+PONG" in resp
    except Exception:
        return False


SERVICE_TESTERS = {
    21:    ("FTP",        _test_ftp),
    22:    ("SSH",        _test_ssh),
    80:    ("HTTP-Basic", _test_http_basic),
    443:   ("HTTPS-Basic",_test_http_basic),
    3306:  ("MySQL",      _test_mysql),
    5432:  ("PostgreSQL", _test_postgresql),
    6379:  ("Redis",      _test_redis),
    8080:  ("HTTP-Basic", _test_http_basic),
    8443:  ("HTTPS-Basic",_test_http_basic),
}


class DefaultCredsTester(BaseTool):
    name = "default_creds"

    def _run(self, target: str, open_ports: list[int] = None, **kwargs) -> dict:
        if not open_ports:
            open_ports = list(SERVICE_TESTERS.keys())

        vulnerable = []
        tested = []

        for port in open_ports:
            if port not in SERVICE_TESTERS:
                continue
            service_name, tester = SERVICE_TESTERS[port]
            log.info(f"Testing default creds on {target}:{port} ({service_name})")

            for user, password in DEFAULT_CREDENTIALS:
                from agent.killswitch import check as ks
                ks()
                display_pass = password if password else "(empty)"
                if tester(target, port, user, password):
                    log.warning(f"SUCCESS {user}:{display_pass} on {target}:{port}")
                    vulnerable.append({
                        "host":     target,
                        "port":     port,
                        "service":  service_name,
                        "username": user,
                        "password": display_pass,
                        # NOTE: Não acessamos nem extraímos nenhum dado após login
                        "note":     "Login possível — nenhum dado foi acessado ou extraído",
                    })
                    break  # Encontrou uma cred válida, não testa mais neste serviço
                tested.append(f"{target}:{port} {user}:{display_pass}")

        return {
            "vulnerable_services": vulnerable,
            "total_tested":        len(tested),
        }
