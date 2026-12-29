"""Análisis heurístico de URLs: detecta patrones típicos de phishing."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .indicators import Finding, score_to_level, total_score

# TLDs que se usan con frecuencia en campañas fraudulentas por su bajo coste.
SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click",
    "country", "stream", "download", "racing", "loan", "win", "bid", "vip",
    "icu", "cam", "rest", "surf", "monster", "buzz", "sbs", "cyou", "lat",
}

# Servicios que acortan enlaces y ocultan el destino real.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "lnkd.in",
    "t.ly", "s.id", "v.gd", "shorte.st",
}

# Marcas que se suplantan habitualmente.
BRANDS = {
    "paypal", "amazon", "netflix", "microsoft", "apple", "google", "facebook",
    "instagram", "whatsapp", "bbva", "santander", "caixabank", "bankinter",
    "correos", "dhl", "ups", "fedex", "hacienda", "seg-social",
    "agenciatributaria", "telefonica", "movistar", "vodafone",
}

# Extensiones que no deberían descargarse desde un enlace de correo.
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".msi", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe",
    ".ps1", ".jar", ".apk", ".iso", ".img", ".hta", ".wsf", ".lnk", ".docm",
    ".xlsm", ".pptm",
}

# Sufijos de segundo nivel habituales (dominios del tipo "ejemplo.co.uk").
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "com.br", "com.mx", "com.ar", "com.co", "com.es", "gob.es",
    "org.es", "edu.es", "net.es", "nom.es", "com.ve", "com.cl", "com.pe",
    "co.nz", "co.za", "co.in", "gov.co",
}


@dataclass
class UrlAnalysis:
    """Resultado del análisis de una URL."""

    url: str
    host: str = ""
    registered_domain: str = ""
    scheme: str = ""
    score: int = 0
    level: str = "Bajo"
    findings: list[Finding] = field(default_factory=list)


def get_registered_domain(host: str) -> str:
    """Obtiene el dominio registrable de un host (aproximación sin whois)."""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_private_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def analyze_url(url: str, network: bool = False) -> UrlAnalysis:
    """Analiza una URL y devuelve los indicadores encontrados.

    `network=True` habilita comprobaciones DNS (resolución del dominio).
    """
    url = (url or "").strip()
    result = UrlAnalysis(url=url)
    if not url:
        return result

    candidate = url if "://" in url else "http://" + url
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").lower()
    except ValueError:
        parts, host = None, ""

    findings = result.findings
    if parts is None or not host:
        findings.append(
            Finding("url_invalid", "URL no válida", "No se pudo interpretar la URL.", 10, "url")
        )
        result.score = total_score(findings)
        result.level = score_to_level(result.score)
        return result

    registered = get_registered_domain(host)
    result.host = host
    result.registered_domain = registered
    result.scheme = parts.scheme

    def add(code: str, title: str, detail: str, points: int) -> None:
        findings.append(Finding(code, title, detail, points, "url"))

    if parts.scheme in ("javascript", "data", "vbscript"):
        add("url_js_scheme", "Esquema peligroso", f"La URL usa el esquema '{parts.scheme}'.", 30)
    if parts.scheme != "https":
        add("url_no_https", "Conexión sin cifrar", "La URL no usa HTTPS.", 5)

    if _is_ip(host):
        add("url_ip_host", "Host con dirección IP", f"En lugar de un dominio se usa la IP {host}.", 20)
        if _is_private_ip(host):
            add("url_private_ip", "IP privada/loopback", "El host apunta a una dirección interna.", 10)
    else:
        labels = host.split(".")
        if any(label.startswith("xn--") for label in labels):
            add(
                "url_punycode",
                "Dominio punycode",
                "Un dominio con 'xn--' puede suplantar caracteres de otro (homógrafo).",
                20,
            )
        if len(labels) >= 5:
            add("url_many_subdomains", "Demasiados subdominios", f"{len(labels)} etiquetas en el host.", 5)
        if registered in SHORTENERS:
            add("url_shortener", "Enlace acortado", f"'{registered}' oculta el destino real.", 10)
        tld = labels[-1] if labels else ""
        if tld in SUSPICIOUS_TLDS:
            add(
                "url_suspicious_tld",
                "TLD sospechoso",
                f"El dominio '.{tld}' se usa mucho en campañas fraudulentas.",
                10,
            )
        brand = next((b for b in BRANDS if b in host), None)
        if brand and brand not in registered.split(".")[0]:
            add(
                "url_brand_subdomain",
                "Marca fuera del dominio registrado",
                f"El host menciona '{brand}' pero el dominio registrado es '{registered}'.",
                25,
            )
        elif not brand:
            brand = next((b for b in BRANDS if b in parts.path.lower()), None)
            if brand:
                add(
                    "url_brand_path",
                    "Marca en la ruta",
                    f"La ruta menciona '{brand}'; el dominio real es '{registered}'.",
                    8,
                )

    if "@" in parts.netloc:
        add(
            "url_userinfo",
            "Credenciales camufladas en la URL",
            "El formato 'usuario@host' hace creer que se visita otra web.",
            25,
        )
    try:
        port = parts.port
    except ValueError:
        port = None
    if port and port not in (80, 443):
        add("url_unusual_port", "Puerto no habitual", f"Puerto {port}.", 5)
    if len(url) > 120:
        add("url_long", "URL inusualmente larga", f"{len(url)} caracteres.", 5)

    path_lower = parts.path.lower()
    ext = next((e for e in DANGEROUS_EXTENSIONS if path_lower.endswith(e)), None)
    if ext:
        add("url_dangerous_ext", "Enlace a archivo ejecutable", f"Termina en '{ext}'.", 15)

    if network and not _is_ip(host):
        try:
            infos = socket.getaddrinfo(host, None)
            ips = {info[4][0] for info in infos}
            if any(_is_private_ip(ip) for ip in ips):
                add(
                    "url_private_resolution",
                    "Resuelve a una IP privada",
                    f"{host} -> {', '.join(sorted(ips))}",
                    10,
                )
        except socket.gaierror:
            add(
                "url_unresolved",
                "El dominio no resuelve",
                "No tiene registro DNS: puede ser un dominio caducado o inventado.",
                5,
            )

    result.score = total_score(findings)
    result.level = score_to_level(result.score)
    return result
