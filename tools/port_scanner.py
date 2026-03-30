"""Varredura de portas com detecção de serviços."""
import socket
import logging
import concurrent.futures
from .base import BaseTool

log = logging.getLogger("port_scanner")

COMMON_PORTS_STR = (
    "21,22,23,25,53,80,110,111,135,139,143,443,445,"
    "993,995,1433,1723,3000,3306,3389,5432,5601,5900,"
    "6379,8080,8161,8443,8888,9090,9200,27017"
)
COMMON_PORTS = [int(p) for p in COMMON_PORTS_STR.split(",")]

# Mapeamento básico porta -> serviço
PORT_SERVICES = {
    21:    "ftp",
    22:    "ssh",
    23:    "telnet",
    25:    "smtp",
    53:    "dns",
    80:    "http",
    110:   "pop3",
    111:   "rpcbind",
    135:   "msrpc",
    139:   "netbios",
    143:   "imap",
    443:   "https",
    445:   "smb",
    993:   "imaps",
    995:   "pop3s",
    1433:  "mssql",
    1723:  "pptp",
    3000:  "grafana",
    3306:  "mysql",
    3389:  "rdp",
    5432:  "postgresql",
    5601:  "kibana",
    5900:  "vnc",
    6379:  "redis",
    8080:  "http-alt",
    8161:  "activemq",
    8443:  "https-alt",
    8888:  "jupyter",
    9090:  "prometheus",
    9200:  "elasticsearch",
    27017: "mongodb",
}


def _try_nmap(target: str, ports: str, arguments: str):
    """Tenta usar nmap se disponível."""
    try:
        import nmap
        nm = nmap.PortScanner()
        nm.scan(hosts=target, ports=ports, arguments=arguments)
        results = {}
        for host in nm.all_hosts():
            host_data = {
                "status":   nm[host].state(),
                "hostname": nm[host].hostname(),
                "ports":    [],
                "backend":  "nmap",
            }
            for proto in nm[host].all_protocols():
                for port in nm[host][proto]:
                    svc = nm[host][proto][port]
                    if svc["state"] == "open":
                        host_data["ports"].append({
                            "port":    port,
                            "proto":   proto,
                            "service": svc.get("name", ""),
                            "product": svc.get("product", ""),
                            "version": svc.get("version", ""),
                            "state":   "open",
                        })
            results[host] = host_data
        return results
    except Exception as e:
        log.warning(f"nmap indisponível ({e}) — usando fallback Python")
        return None


def _scan_port(host: str, port: int, timeout: float = 1.5) -> dict | None:
    """Testa uma porta via socket puro."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {
                "port":    port,
                "proto":   "tcp",
                "service": PORT_SERVICES.get(port, "unknown"),
                "product": "",
                "version": "",
                "state":   "open",
            }
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def _expand_cidr(target: str) -> list[str]:
    """Expande CIDR simples /24. Para ranges maiores usa nmap."""
    if "/" not in target:
        return [target]
    try:
        import ipaddress
        net = ipaddress.ip_network(target, strict=False)
        hosts = list(net.hosts())
        if len(hosts) > 512:
            log.warning(f"Range muito grande ({len(hosts)} hosts) — limitando a /24")
            hosts = hosts[:254]
        return [str(h) for h in hosts]
    except ValueError:
        return [target]


def _fallback_scan(target: str, ports: list[int]) -> dict:
    """Varredura via socket quando nmap não está disponível."""
    hosts_to_scan = _expand_cidr(target)
    results = {}

    for host in hosts_to_scan:
        from agent.killswitch import check as ks
        ks()
        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(_scan_port, host, p): p for p in ports}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)

        if open_ports:
            results[host] = {
                "status":   "up",
                "hostname": "",
                "ports":    sorted(open_ports, key=lambda x: x["port"]),
                "backend":  "socket",
            }

    return results


class PortScanner(BaseTool):
    name = "port_scanner"

    def _run(self, target: str, ports: str = COMMON_PORTS_STR, **kwargs) -> dict:
        log.info(f"Scanning {target} ports: {ports}")
        port_list = [int(p.strip()) for p in ports.split(",") if p.strip().isdigit()]

        # Tenta nmap primeiro (mais preciso + detecção de versão)
        nmap_results = _try_nmap(target, ports, "-sV -T4 --open")
        if nmap_results is not None:
            log.info(f"nmap: {len(nmap_results)} hosts")
            return {"hosts": nmap_results, "backend": "nmap"}

        # Fallback: socket puro
        results = _fallback_scan(target, port_list)
        log.info(f"socket fallback: {len(results)} hosts com portas abertas")
        return {"hosts": results, "backend": "socket"}
