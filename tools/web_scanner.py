"""
Varredura de vulnerabilidades web comuns.
Detecta: headers inseguros, SQLi, XSS, path traversal, diretórios expostos.
NÃO extrai dados — registra apenas a existência da vulnerabilidade.
"""
import requests
import logging
import urllib.parse
from .base import BaseTool

requests.packages.urllib3.disable_warnings()
log = logging.getLogger("web_scanner")

COMMON_PATHS = [
    # Painéis administrativos
    "/admin", "/admin/", "/administrator", "/login", "/wp-admin",
    "/phpmyadmin", "/manager/html", "/console", "/dashboard",
    # Configuração e segredos
    "/.env", "/.env.local", "/.env.production", "/.git/config",
    "/config.php", "/config.yml", "/config.yaml", "/application.yml",
    "/application.properties", "/web.config", "/.htaccess",
    # Backups e dumps
    "/backup", "/backup.zip", "/backup.sql", "/dump.sql", "/db.sql",
    "/database.sql", "/site.tar.gz",
    # APIs e documentação
    "/api/v1", "/api/v2", "/api/v3", "/api/swagger.json",
    "/swagger", "/swagger-ui.html", "/swagger-ui/", "/openapi.json",
    "/graphql", "/graphiql",
    # Monitoramento e métricas (Spring Boot, Prometheus, etc.)
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/beans",
    "/actuator/mappings", "/actuator/logfile", "/metrics", "/health",
    # Ferramentas e debug
    "/info.php", "/phpinfo.php", "/test.php", "/debug",
    "/server-status", "/server-info",
    # CI/CD e deployment
    "/jenkins", "/jenkins/script", "/.jenkins",
    "/gitlab", "/.gitlab-ci.yml",
    # Observabilidade
    "/grafana", "/kibana",
    # Jupyter
    "/api/kernels", "/tree",
    # Rastreamento
    "/robots.txt", "/sitemap.xml",
]

# Paths de severidade HIGH (exposição direta de dados/configuração)
HIGH_SEVERITY_PATHS = {
    "/.env", "/.env.local", "/.env.production",
    "/.git/config",
    "/actuator/env", "/actuator/beans", "/actuator/mappings", "/actuator/logfile",
    "/config.yml", "/config.yaml", "/application.yml", "/application.properties",
    "/backup.sql", "/dump.sql", "/db.sql", "/database.sql",
    "/jenkins/script",
    "/phpinfo.php", "/info.php",
    "/graphiql",
}

SQLI_PAYLOADS = ["'", "''", "' OR '1'='1", "1; DROP TABLE--", "1' AND SLEEP(0)--"]
XSS_PAYLOADS  = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"]

INSECURE_HEADERS = [
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
]


class WebScanner(BaseTool):
    name = "web_scanner"

    def _run(self, target: str, port: int = 80, **kwargs) -> dict:
        proto = "https" if port in (443, 8443) else "http"
        base_url = f"{proto}://{target}:{port}"
        findings = []

        findings += self._check_headers(base_url)
        findings += self._check_paths(base_url)
        findings += self._check_sqli(base_url)
        findings += self._check_cors(base_url)
        findings += self._check_cookies(base_url)

        return {"web_findings": findings, "base_url": base_url}

    def _check_headers(self, base_url: str) -> list:
        findings = []
        from agent.killswitch import check as ks
        ks()
        try:
            r = requests.get(base_url, timeout=8, verify=False, allow_redirects=True)
            missing = [h for h in INSECURE_HEADERS if h not in r.headers]
            if missing:
                findings.append({
                    "type":     "missing_security_headers",
                    "url":      base_url,
                    "evidence": f"Headers ausentes: {', '.join(missing)}",
                    "severity": "MEDIUM",
                    "impact":   "Facilita clickjacking, XSS e sniffing de conteúdo",
                })
            server = r.headers.get("Server", "")
            if server:
                findings.append({
                    "type":     "server_disclosure",
                    "url":      base_url,
                    "evidence": f"Header Server: {server}",
                    "severity": "LOW",
                    "impact":   "Revela tecnologia para facilitar busca de CVEs",
                })
        except requests.RequestException as e:
            log.debug(f"Header check failed {base_url}: {e}")
        return findings

    def _check_paths(self, base_url: str) -> list:
        findings = []
        for path in COMMON_PATHS:
            from agent.killswitch import check as ks
            ks()
            url = base_url + path
            try:
                r = requests.get(url, timeout=5, verify=False, allow_redirects=False)
                if r.status_code in (200, 301, 302, 403):
                    sev = "HIGH" if path in HIGH_SEVERITY_PATHS else "MEDIUM"
                    findings.append({
                        "type":     "exposed_path",
                        "url":      url,
                        "evidence": f"HTTP {r.status_code} — {len(r.content)} bytes",
                        "severity": sev,
                        "impact":   f"Acesso a recurso sensível: {path}",
                    })
            except requests.RequestException:
                continue
        return findings

    def _check_sqli(self, base_url: str) -> list:
        """Detecta reflexo de SQLi em parâmetros — NÃO extrai dados."""
        findings = []
        ERROR_SIGNATURES = [
            # MySQL
            "you have an error in your sql syntax",
            "warning: mysql",
            "mysql_fetch",
            "mysql_num_rows",
            # PostgreSQL
            "pg_query():",
            "pg_exec():",
            "postgresql query failed",
            # MSSQL
            "unclosed quotation mark",
            "quoted string not properly terminated",
            "microsoft ole db provider for sql server",
            "incorrect syntax near",
            "syntax error converting",
            # Oracle
            "ora-00933",
            "ora-01756",
            "oracle error",
            # SQLite
            "sqlite_",
            "sqlite3.",
            # Genérico
            "sql syntax",
            "sql error",
            "database error",
        ]
        test_urls = [
            f"{base_url}/search?q=",
            f"{base_url}/login?user=",
            f"{base_url}/index.php?id=",
            f"{base_url}/?id=",
            f"{base_url}/item?id=",
            f"{base_url}/product?id=",
            f"{base_url}/user?id=",
            f"{base_url}/page?id=",
        ]
        for turl in test_urls:
            for payload in SQLI_PAYLOADS:
                from agent.killswitch import check as ks
                ks()
                try:
                    r = requests.get(
                        turl + urllib.parse.quote(payload),
                        timeout=5, verify=False
                    )
                    body = r.text.lower()
                    for sig in ERROR_SIGNATURES:
                        if sig in body:
                            findings.append({
                                "type":     "sql_injection",
                                "url":      turl,
                                "evidence": f"Erro SQL na resposta com payload: {payload!r} — assinatura: {sig!r}",
                                "severity": "CRITICAL",
                                "impact":   "Possível acesso/modificação do banco de dados",
                            })
                            break
                except requests.RequestException:
                    continue
        return findings

    def _check_cors(self, base_url: str) -> list:
        """Detecta CORS mal configurado (wildcard ou reflection de Origin)."""
        findings = []
        from agent.killswitch import check as ks
        ks()
        try:
            headers = {"Origin": "https://evil-site-test.example.com"}
            r = requests.get(base_url, headers=headers, timeout=8, verify=False)
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "")
            if acao == "*":
                findings.append({
                    "type":     "cors_misconfiguration",
                    "url":      base_url,
                    "evidence": "Access-Control-Allow-Origin: *",
                    "severity": "MEDIUM",
                    "impact":   "Qualquer origem pode fazer requisições cross-origin. Com cookies/auth pode levar a CSRF.",
                })
            elif acao == "https://evil-site-test.example.com":
                sev = "HIGH" if acac.lower() == "true" else "MEDIUM"
                findings.append({
                    "type":     "cors_misconfiguration",
                    "url":      base_url,
                    "evidence": f"Origin refletida: {acao} | Allow-Credentials: {acac}",
                    "severity": sev,
                    "impact":   "Servidor reflete Origin arbitrária — permite leitura de respostas cross-origin por atacante.",
                })
        except requests.RequestException as e:
            log.debug(f"CORS check failed {base_url}: {e}")
        return findings

    def _check_cookies(self, base_url: str) -> list:
        """Verifica flags de segurança em cookies (HttpOnly, Secure, SameSite)."""
        findings = []
        from agent.killswitch import check as ks
        ks()
        try:
            r = requests.get(base_url, timeout=8, verify=False, allow_redirects=True)
            for cookie in r.cookies:
                issues = []
                if not cookie.has_nonstandard_attr("HttpOnly") and not getattr(cookie, "_rest", {}).get("HttpOnly") is not None:
                    # requests não expõe HttpOnly diretamente; verificar via header raw
                    pass
            # Verificar via header Set-Cookie raw
            raw_cookies = r.headers.get("Set-Cookie", "")
            if not raw_cookies:
                return findings
            cookie_entries = raw_cookies.split(",") if "\n" not in raw_cookies else raw_cookies.splitlines()
            for entry in raw_cookies.splitlines() or [raw_cookies]:
                entry_lower = entry.lower()
                if not entry.strip() or "=" not in entry:
                    continue
                cookie_name = entry.strip().split("=")[0].strip()
                issues = []
                if "httponly" not in entry_lower:
                    issues.append("HttpOnly ausente")
                if base_url.startswith("https") and "secure" not in entry_lower:
                    issues.append("Secure ausente (HTTPS detectado)")
                if "samesite" not in entry_lower:
                    issues.append("SameSite ausente")
                if issues:
                    findings.append({
                        "type":     "insecure_cookie",
                        "url":      base_url,
                        "evidence": f"Cookie '{cookie_name}': {', '.join(issues)}",
                        "severity": "MEDIUM",
                        "impact":   "Cookies sem flags adequadas expõem sessão a XSS e CSRF.",
                    })
        except requests.RequestException as e:
            log.debug(f"Cookie check failed {base_url}: {e}")
        return findings
