"""
Classifica o tipo de host com base no perfil de portas e banners detectados.
Usado para contextualizar a severidade real dos findings.
"""

HOST_TYPE_LABELS = {
    "router":       "Roteador/Gateway",
    "windows_pc":   "Estação Windows",
    "linux_server": "Servidor Linux",
    "nas":          "NAS/Storage",
    "printer":      "Impressora",
    "iot":          "Dispositivo IoT",
    "unknown":      "Desconhecido",
}

# Banners de servidores web embutidos comuns em roteadores e dispositivos IoT
_ROUTER_WEB_SERVERS = {
    "lighttpd", "mini_httpd", "uhttpd", "boa", "thttpd",
    "allegro", "rompage", "micro_httpd", "netgear", "draytek",
}

# Produtos que indicam NAS
_NAS_PRODUCTS = {
    "synology", "qnap", "openmediavault", "freenas", "truenas",
    "buffalo", "western digital", "wd my cloud",
}


def classify_host(host: str, ports: list[dict]) -> dict:
    """
    Recebe IP e lista de portas abertas (dicts com 'port', 'service', 'product', 'version').
    Retorna dict com 'type', 'label' e 'confidence'.
    """
    open_port_nums = {p["port"] for p in ports}
    all_products   = " ".join(
        (p.get("product", "") + " " + p.get("version", "") + " " + p.get("service", "")).lower()
        for p in ports
    )

    # ── Impressora ────────────────────────────────────────────────────────────
    if open_port_nums & {9100, 631} or "printer" in all_products or "jetdirect" in all_products:
        return _result("printer", "high")

    # ── NAS ──────────────────────────────────────────────────────────────────
    if any(nas in all_products for nas in _NAS_PRODUCTS):
        return _result("nas", "high")
    # NAS sem produto identificado: SMB + web admin, sem portas Windows puras
    if {445, 80} <= open_port_nums and not open_port_nums & {135, 3389}:
        if "synology" in all_products or "qnap" in all_products:
            return _result("nas", "high")

    # ── Roteador/Gateway ─────────────────────────────────────────────────────
    router_score = 0
    # IP terminando em .1 ou .254 é forte indicador de gateway
    last_octet = host.split(".")[-1] if "." in host else ""
    if last_octet in ("1", "254"):
        router_score += 2
    # Servidor web embutido
    if any(srv in all_products for srv in _ROUTER_WEB_SERVERS):
        router_score += 2
    # Telnet ativo (comum em roteadores/IoT, raro em PCs)
    if 23 in open_port_nums:
        router_score += 1
    # DNS local
    if 53 in open_port_nums:
        router_score += 1
    # Sem marcadores Windows
    has_windows = bool(open_port_nums & {135, 139, 445, 3389})
    if not has_windows:
        router_score += 1

    if router_score >= 3:
        conf = "high" if router_score >= 5 else "medium"
        return _result("router", conf)

    # ── Windows PC / Servidor Windows ────────────────────────────────────────
    windows_score = 0
    if open_port_nums & {135, 139}:
        windows_score += 2
    if 445 in open_port_nums:
        windows_score += 2
    if 3389 in open_port_nums:
        windows_score += 1
    if 5985 in open_port_nums or 5986 in open_port_nums:
        windows_score += 1
    if "windows" in all_products or "microsoft" in all_products:
        windows_score += 2

    if windows_score >= 3:
        conf = "high" if windows_score >= 5 else "medium"
        return _result("windows_pc", conf)

    # ── Servidor Linux ────────────────────────────────────────────────────────
    linux_score = 0
    if 22 in open_port_nums:
        linux_score += 1
    if "openssh" in all_products or "linux" in all_products:
        linux_score += 2
    if open_port_nums & {80, 443, 8080} and "apache" in all_products:
        linux_score += 2
    if "nginx" in all_products:
        linux_score += 2
    # Bancos de dados comuns em servidores Linux
    if open_port_nums & {3306, 5432, 6379, 27017, 9200}:
        linux_score += 1

    if linux_score >= 2:
        conf = "high" if linux_score >= 4 else "medium"
        return _result("linux_server", conf)

    # ── IoT genérico ─────────────────────────────────────────────────────────
    # Poucos serviços + web simples + sem SSH/Windows
    if len(open_port_nums) <= 3 and open_port_nums & {80, 8080} and not open_port_nums & {22, 135}:
        return _result("iot", "low")

    return _result("unknown", "low")


def _result(host_type: str, confidence: str) -> dict:
    return {
        "type":       host_type,
        "label":      HOST_TYPE_LABELS[host_type],
        "confidence": confidence,
    }
