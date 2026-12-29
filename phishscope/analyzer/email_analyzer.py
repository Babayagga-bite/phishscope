"""Análisis de correos electrónicos (.eml) en busca de indicadores de phishing."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from .indicators import Finding, score_to_level, total_score
from .url_analyzer import (
    BRANDS,
    DANGEROUS_EXTENSIONS,
    UrlAnalysis,
    analyze_url,
    get_registered_domain,
)

# Palabras que aparecen con frecuencia en mensajes que buscan presión o engaño.
URGENCY_KEYWORDS = (
    "urgente", "urgent", "inmediato", "immediately", "suspendida", "suspendido",
    "suspended", "bloqueada", "bloqueado", "verifica", "verificar", "verify",
    "confirma", "confirm", "contraseña", "password", "credenciales", "caduca",
    "expira", "expired", "premio", "ganador", "has ganado", "loteria", "lotería",
    "herencia", "bitcoin", "criptomoneda", "reembolso", "refund", "factura adjunta",
    "datos bancarios", "tarjeta", "transferencia", "pago pendiente", "último aviso",
    "accion requerida", "acción requerida", "haz clic", "click aquí", "click here",
)

_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+", re.IGNORECASE)
_MAX_URLS = 8


@dataclass
class EmailAnalysis:
    """Resultado del análisis de un correo."""

    subject: str = ""
    sender: str = ""
    sender_display: str = ""
    sender_domain: str = ""
    reply_to: str = ""
    return_path: str = ""
    authentication: dict[str, str] = field(default_factory=dict)
    attachments: list[str] = field(default_factory=list)
    urls: list[UrlAnalysis] = field(default_factory=list)
    score: int = 0
    level: str = "Bajo"
    findings: list[Finding] = field(default_factory=list)


class _HtmlInfo(HTMLParser):
    """Extrae enlaces, formularios y campos de contraseña del HTML del correo."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.forms: list[str] = []
        self.has_password_input = False
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self._href = attrs["href"]
            self._text = []
        elif tag == "input" and (attrs.get("type") or "").lower() == "password":
            self.has_password_input = True
        elif tag == "form":
            self.forms.append(attrs.get("action") or "")

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, " ".join("".join(self._text).split())))
            self._href = None
            self._text = []


def _domain_of(address: str) -> str:
    _, addr = parseaddr(address or "")
    if "@" in addr:
        return addr.rsplit("@", 1)[-1].lower().strip("> ")
    return ""


def _extract_auth_results(msg) -> dict[str, str]:
    results: dict[str, list[str]] = {}
    for header in msg.get_all("Authentication-Results") or []:
        for mech, value in re.findall(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z]+)", str(header)):
            results.setdefault(mech.lower(), []).append(value.lower())
    out: dict[str, str] = {}
    for mech, values in results.items():
        if "fail" in values:
            out[mech] = "fail"
        elif "softfail" in values:
            out[mech] = "softfail"
        elif "pass" in values:
            out[mech] = "pass"
        else:
            out[mech] = values[0]
    return out


def _walk(msg):
    """Separa el correo en cuerpo de texto, cuerpo HTML y nombres de adjuntos."""
    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename:
            attachments.append(filename)
            continue
        ctype = part.get_content_type()
        try:
            payload = part.get_content()
        except Exception:  # contenido mal formado o charset desconocido
            payload = part.get_payload(decode=True) or b""
            if isinstance(payload, bytes):
                payload = payload.decode(part.get_content_charset() or "utf-8", "replace")
        if not isinstance(payload, str):
            payload = str(payload)
        if ctype == "text/html":
            html_parts.append(payload)
        elif ctype == "text/plain":
            text_parts.append(payload)
    return text_parts, html_parts, attachments


def _strip_tags(html: str) -> str:
    return re.sub(r"<[^>]+>", " ", html)


def _keyword_matches(text: str) -> list[str]:
    low = text.lower()
    return [keyword for keyword in URGENCY_KEYWORDS if keyword in low]


def _host_of(url: str) -> str:
    try:
        candidate = url if "://" in url else "http://" + url
        return (urlsplit(candidate).hostname or "").lower()
    except ValueError:
        return ""


def _looks_like_url(text: str) -> bool:
    return bool(
        re.match(
            r"(?i)^(https?://)?(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(/.*)?$",
            text.strip(),
        )
    )


def _extract_urls(text: str, html_text: str, links: list[tuple[str, str]]) -> list[str]:
    urls: list[str] = []
    for href, _ in links:
        if href.lower().startswith(("http://", "https://", "www.")):
            urls.append(href)
    for source in (text, html_text):
        for match in _URL_RE.findall(source):
            urls.append(match.rstrip(".,;:)]"))
    # Conserva el orden original pero sin duplicados.
    return list(dict.fromkeys(urls))


def analyze_email(raw: str, network: bool = False) -> EmailAnalysis:
    """Analiza un correo en formato .eml (texto completo) o un cuerpo simple.

    `network=True` habilita comprobaciones DNS sobre los enlaces encontrados.
    """
    msg = Parser(policy=policy.default).parsestr(raw)
    result = EmailAnalysis()
    result.subject = str(msg.get("Subject", "")).strip()
    display, addr = parseaddr(str(msg.get("From", "")))
    result.sender_display = display
    result.sender = addr
    result.sender_domain = _domain_of(addr)
    result.reply_to = _domain_of(msg.get("Reply-To"))
    result.return_path = _domain_of(msg.get("Return-Path"))
    result.authentication = _extract_auth_results(msg)

    text_parts, html_parts, attachments = _walk(msg)
    result.attachments = attachments
    body_text = "\n".join(text_parts)
    html_text = "\n".join(html_parts)
    html_info = _HtmlInfo()
    for chunk in html_parts:
        html_info.feed(chunk)
    html_info.close()
    plain_all = body_text + "\n" + _strip_tags(html_text)

    findings = result.findings

    def add(code: str, title: str, detail: str, points: int, category: str = "email") -> None:
        findings.append(Finding(code, title, detail, points, category))

    # --- Suplantación en el remitente -------------------------------------
    if display:
        if "@" in display:
            add(
                "mail_display_mismatch",
                "Nombre mostrado con otra dirección",
                f"Se muestra '{display}' pero el remitente real es {addr}.",
                10,
            )
        brand = next((b for b in BRANDS if b in display.lower()), None)
        if brand:
            registered = get_registered_domain(result.sender_domain)
            core = registered.split(".")[0] if registered else ""
            if core != brand:
                add(
                    "mail_brand_display",
                    "Suplantación de marca",
                    f"El nombre mostrado menciona '{brand}' pero el dominio registrado "
                    f"es '{registered or result.sender_domain}'.",
                    15,
                )
    if result.reply_to and get_registered_domain(result.reply_to) != get_registered_domain(
        result.sender_domain
    ):
        add(
            "mail_reply_to_mismatch",
            "Reply-To distinto del remitente",
            f"Responde a '{result.reply_to}', no a '{result.sender_domain}'.",
            10,
        )
    if result.return_path and get_registered_domain(result.return_path) != get_registered_domain(
        result.sender_domain
    ):
        add(
            "mail_return_path_mismatch",
            "Return-Path distinto del remitente",
            f"El rebote va a '{result.return_path}'.",
            5,
        )

    # --- Autenticación SPF / DKIM / DMARC ----------------------------------
    auth = result.authentication
    for mech, label, points in (("spf", "SPF", 12), ("dkim", "DKIM", 8), ("dmarc", "DMARC", 15)):
        value = auth.get(mech)
        if value == "fail":
            add(f"mail_auth_{mech}_fail", f"Fallo de autenticación {label}", f"{label}=fail.", points)
        elif value == "softfail":
            add(
                f"mail_auth_{mech}_softfail",
                f"Autenticación {label} dudosa",
                f"{label}=softfail.",
                points // 2,
            )
    if not auth:
        add(
            "mail_auth_missing",
            "Sin resultados de autenticación",
            "No hay cabecera Authentication-Results: no se pudo verificar SPF/DKIM/DMARC.",
            5,
        )

    # --- Presión psicológica ---------------------------------------------
    subject_matches = _keyword_matches(result.subject)
    if subject_matches:
        add(
            "mail_subject_urgency",
            "Asunto con palabras de presión",
            f"Coincidencias: {', '.join(subject_matches)}.",
            min(10, 5 * len(subject_matches)),
        )
    body_matches = _keyword_matches(plain_all)
    if body_matches:
        add(
            "mail_body_urgency",
            "Cuerpo con palabras de presión",
            f"Coincidencias: {', '.join(body_matches[:8])}.",
            min(10, 5 * len(body_matches)),
        )

    # --- Enlaces engañosos y formularios -----------------------------------
    mismatches: list[tuple[str, str]] = []
    for href, text in html_info.links:
        if not _looks_like_url(text):
            continue
        text_host = _host_of(text)
        href_host = _host_of(href)
        if not text_host or not href_host:
            continue
        if get_registered_domain(text_host) != get_registered_domain(href_host):
            mismatches.append((text, href))
    if mismatches:
        text, href = mismatches[0]
        add(
            "mail_link_mismatch",
            "Enlace engañoso",
            f"El texto muestra '{text}' pero apunta a '{href}'"
            + (f" (y {len(mismatches) - 1} más)." if len(mismatches) > 1 else "."),
            min(30, 25 * len(mismatches)),
        )
    if html_info.has_password_input:
        add(
            "mail_password_form",
            "Formulario que pide contraseña",
            "Un correo no debería pedir credenciales mediante un formulario.",
            10,
        )

    # --- Adjuntos ----------------------------------------------------------
    dangerous = [a for a in attachments if Path(a).suffix.lower() in DANGEROUS_EXTENSIONS]
    if dangerous:
        add(
            "mail_dangerous_attachment",
            "Adjunto ejecutable",
            f"Archivos peligrosos: {', '.join(dangerous)}.",
            20,
        )

    # --- URLs del cuerpo ---------------------------------------------------
    unique_urls = _extract_urls(plain_all, html_text, html_info.links)[:_MAX_URLS]
    result.urls = [analyze_url(u, network=network) for u in unique_urls]
    if result.urls:
        worst = max(result.urls, key=lambda u: u.score)
        if worst.score:
            add(
                "mail_suspicious_urls",
                "Enlaces sospechosos",
                f"{len(result.urls)} enlaces analizados; el peor es '{worst.url}' "
                f"({worst.score}/100, {worst.level}).",
                min(30, round(worst.score * 0.3)),
            )

    result.score = total_score(findings)
    result.level = score_to_level(result.score)
    return result
