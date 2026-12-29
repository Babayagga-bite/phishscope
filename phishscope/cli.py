"""Interfaz de línea de comandos de PhishScope."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyzer.email_analyzer import analyze_email
from .analyzer.report import (
    render_email_text,
    render_html_report,
    render_url_text,
    to_json,
)
from .analyzer.url_analyzer import analyze_url

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


def _read_source(source: str) -> str:
    """Devuelve el contenido de un archivo o el propio texto recibido."""
    path = Path(source)
    if path.exists() and path.is_file():
        return path.read_text(encoding="utf-8", errors="replace")
    return source


def _use_color(no_color: bool) -> bool:
    return sys.stdout.isatty() and not no_color


def cmd_email(args) -> int:
    raw = _read_source(args.source)
    result = analyze_email(raw, network=args.network)
    if args.json:
        print(to_json(result))
    else:
        print(render_email_text(result, color=_use_color(args.no_color)))
    if args.html:
        Path(args.html).write_text(render_html_report(result, kind="email"), encoding="utf-8")
        print(f"\nInforme HTML guardado en {args.html}")
    return 1 if result.level in ("Alto", "Crítico") else 0


def cmd_url(args) -> int:
    result = analyze_url(args.url, network=args.network)
    if args.json:
        print(to_json(result))
    else:
        print(render_url_text(result, color=_use_color(args.no_color)))
    if args.html:
        Path(args.html).write_text(render_html_report(result, kind="url"), encoding="utf-8")
        print(f"\nInforme HTML guardado en {args.html}")
    return 1 if result.level in ("Alto", "Crítico") else 0


def cmd_web(args) -> int:
    from .web import main as web_main

    web_main(host=args.host, port=args.port, debug=args.debug)
    return 0


def cmd_demo(args) -> int:
    samples = sorted(SAMPLES_DIR.glob("*.eml"))
    if not samples:
        print(f"No hay correos de ejemplo en {SAMPLES_DIR}")
        return 1
    print(f"Analizando {len(samples)} correos de ejemplo...\n")
    for path in samples:
        result = analyze_email(path.read_text(encoding="utf-8", errors="replace"))
        print(f"  {path.name:<30} {result.score:3}/100  {result.level:<8} {result.subject[:48]}")
    print("\nUsa 'python -m phishscope.cli email samples/<archivo>.eml' para ver el detalle.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishscope",
        description="Analizador de correos y enlaces de phishing.",
    )
    parser.add_argument("--version", action="version", version="phishscope 1.0.0")
    sub = parser.add_subparsers(dest="command", required=True)

    p_email = sub.add_parser("email", help="Analiza un correo (.eml o texto pegado)")
    p_email.add_argument("source", help="Ruta a un archivo .eml o el propio correo como texto")
    p_email.add_argument("--json", action="store_true", help="Salida en JSON")
    p_email.add_argument("--html", metavar="DESTINO", help="Guarda un informe HTML en DESTINO")
    p_email.add_argument("--network", action="store_true", help="Habilita comprobaciones DNS")
    p_email.add_argument("--no-color", action="store_true", help="Desactiva los colores")
    p_email.set_defaults(func=cmd_email)

    p_url = sub.add_parser("url", help="Analiza una URL")
    p_url.add_argument("url", help="URL sospechosa (se acepta sin esquema)")
    p_url.add_argument("--json", action="store_true", help="Salida en JSON")
    p_url.add_argument("--html", metavar="DESTINO", help="Guarda un informe HTML en DESTINO")
    p_url.add_argument("--network", action="store_true", help="Habilita comprobaciones DNS")
    p_url.add_argument("--no-color", action="store_true", help="Desactiva los colores")
    p_url.set_defaults(func=cmd_url)

    p_web = sub.add_parser("web", help="Arranca la interfaz web")
    p_web.add_argument("--host", default="127.0.0.1", help="Interfaz de escucha (por defecto 127.0.0.1)")
    p_web.add_argument("--port", type=int, default=5000, help="Puerto (por defecto 5000)")
    p_web.add_argument("--debug", action="store_true", help="Modo depuración de Flask")
    p_web.set_defaults(func=cmd_web)

    p_demo = sub.add_parser("demo", help="Analiza los correos de ejemplo incluidos")
    p_demo.set_defaults(func=cmd_demo)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
