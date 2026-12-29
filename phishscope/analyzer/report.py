"""Renderizado de resultados en texto (terminal), JSON y HTML."""

from __future__ import annotations

import dataclasses
import html
import json

RESET = "\033[0m"
BOLD = "\033[1m"
_LEVEL_COLORS = {
    "Bajo": "\033[32m",
    "Medio": "\033[33m",
    "Alto": "\033[31m",
    "Crítico": "\033[35m",
}
_BAR_WIDTH = 24


def _paint(text: str, code: str, color: bool) -> str:
    return f"{code}{text}{RESET}" if color else text


def _score_line(score: int, level: str, color: bool) -> str:
    filled = round(score / 100 * _BAR_WIDTH)
    bar = "█" * filled + "░" * (_BAR_WIDTH - filled)
    line = f"Riesgo: [{bar}] {score:3}/100  {level.upper()}"
    return _paint(line, _LEVEL_COLORS.get(level, ""), color)


def _finding_lines(findings, color: bool) -> list[str]:
    if not findings:
        return ["Sin indicadores sospechosos."]
    lines = [f"{BOLD}Indicadores ({len(findings)}):{RESET}"] if color else [f"Indicadores ({len(findings)}):"]
    for f in findings:
        header = f"  [{f.severity.upper():5}] +{f.points:<2} {f.title}"
        lines.append(_paint(header, _LEVEL_COLORS.get("Alto", ""), color and f.points >= 20))
        if f.detail:
            lines.append(f"          {f.detail}")
    return lines


def render_url_text(result, color: bool = True) -> str:
    lines = [
        _paint(f"URL: {result.url}", BOLD, color),
        f"Host: {result.host or '-'}   Dominio registrado: {result.registered_domain or '-'}",
        _score_line(result.score, result.level, color),
        "",
    ]
    lines.extend(_finding_lines(result.findings, color))
    return "\n".join(lines)


def render_email_text(result, color: bool = True) -> str:
    lines = [
        _paint(f"Asunto: {result.subject or '(sin asunto)'}", BOLD, color),
        f"De: {result.sender_display or '-'} <{result.sender or '-'}>",
        f"Reply-To: {result.reply_to or '-'}   Return-Path: {result.return_path or '-'}",
        "Autenticación: "
        + (", ".join(f"{k.upper()}={v}" for k, v in result.authentication.items()) or "sin datos"),
        _score_line(result.score, result.level, color),
        "",
    ]
    lines.extend(_finding_lines(result.findings, color))
    if result.attachments:
        lines.extend(["", f"Adjuntos: {', '.join(result.attachments)}"])
    if result.urls:
        lines.extend(["", "Enlaces analizados:"])
        for u in sorted(result.urls, key=lambda u: u.score, reverse=True):
            lines.append(f"  {u.score:3}/100  {u.level:<8} {u.url}")
    return "\n".join(lines)


def to_dict(result) -> dict:
    """Convierte un resultado en un diccionario serializable."""
    return dataclasses.asdict(result)


def to_json(result) -> str:
    """Serializa un resultado a JSON legible."""
    return json.dumps(to_dict(result), ensure_ascii=False, indent=2)


def render_html_report(result, kind: str = "email") -> str:
    """Genera un informe HTML autónomo (sin dependencias) del resultado."""
    colors = {"Bajo": "#2ecc71", "Medio": "#f1c40f", "Alto": "#ff7a45", "Crítico": "#ff2d55"}
    color = colors.get(result.level, "#8b94ad")
    rows = []
    for f in result.findings:
        detail = f"<p>{html.escape(f.detail)}</p>" if f.detail else ""
        rows.append(
            f'<li class="sev-{html.escape(f.severity)}"><b>{html.escape(f.title)}</b>'
            f' <span class="pts">+{f.points}</span>{detail}</li>'
        )
    meta = []
    if kind == "email":
        meta = [
            ("Asunto", result.subject),
            ("De", f"{result.sender_display} <{result.sender}>"),
            ("Reply-To", result.reply_to),
            ("Return-Path", result.return_path),
            (
                "Autenticación",
                ", ".join(f"{k.upper()}={v}" for k, v in result.authentication.items()) or "sin datos",
            ),
            ("Adjuntos", ", ".join(result.attachments)),
        ]
    else:
        meta = [("URL", result.url), ("Host", result.host), ("Dominio registrado", result.registered_domain)]
    meta_html = "".join(
        f"<tr><th>{html.escape(str(k))}</th><td>{html.escape(str(v))}</td></tr>"
        for k, v in meta
        if v
    )
    urls_html = ""
    if kind == "email" and result.urls:
        items = "".join(
            f"<tr><td>{u.score}/100</td><td>{html.escape(u.level)}</td><td>{html.escape(u.url)}</td></tr>"
            for u in sorted(result.urls, key=lambda u: u.score, reverse=True)
        )
        urls_html = (
            "<h2>Enlaces analizados</h2><table><tr><th>Puntuación</th><th>Nivel</th>"
            f"<th>URL</th></tr>{items}</table>"
        )
    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><title>Informe PhishScope</title>
<style>
body {{ font-family: system-ui, sans-serif; background:#0b1020; color:#e8ecf8; margin:0; padding:32px; }}
main {{ max-width: 840px; margin: 0 auto; background:#121a30; border:1px solid #22304d; border-radius:14px; padding:28px; }}
h1 {{ margin:0 0 4px; color:{color}; }}
.score {{ font-size: 2.6rem; font-weight: 800; color:{color}; margin: 18px 0 4px; }}
.bar {{ height: 10px; background:#0a0f1d; border-radius: 999px; overflow: hidden; }}
.bar div {{ height: 100%; width:{result.score}%; background:{color}; }}
.level {{ display:inline-block; border:1px solid {color}; color:{color}; border-radius:999px; padding:2px 12px; font-weight:700; }}
table {{ border-collapse: collapse; width:100%; margin: 12px 0; }}
th, td {{ text-align:left; padding:6px 8px; border-bottom:1px solid #22304d; vertical-align: top; }}
th {{ color:#8b94ad; width: 180px; }}
ul {{ list-style:none; padding:0; }}
li {{ background:#0e1526; border-left:4px solid #8b94ad; border-radius:8px; padding:10px 14px; margin:10px 0; }}
li p {{ margin:6px 0 0; color:#b8c1d9; }}
.sev-alta {{ border-left-color:#ff2d55; }}
.sev-media {{ border-left-color:#ff7a45; }}
.sev-baja {{ border-left-color:#f1c40f; }}
.pts {{ float:right; color:#00e5c3; font-weight:700; }}
footer {{ color:#8b94ad; text-align:center; margin-top:24px; font-size:.8rem; }}
</style></head><body><main>
<h1>PhishScope</h1>
<p style="color:#8b94ad;margin:0;">Informe de análisis · {html.escape(kind)}</p>
<div class="score">{result.score}<span style="font-size:1rem;color:#8b94ad;">/100</span></div>
<span class="level">{html.escape(result.level)}</span>
<div class="bar"><div></div></div>
<table>{meta_html}</table>
<h2>Indicadores</h2>
<ul>{''.join(rows) or '<li>Sin indicadores sospechosos.</li>'}</ul>
{urls_html}
<footer>Generado por PhishScope · herramienta educativa de apoyo, no sustituye el criterio de un analista.</footer>
</main></body></html>"""
