"""Interfaz web (Flask) de PhishScope."""

from __future__ import annotations

from pathlib import Path

from flask import Flask, render_template, request

from .analyzer.email_analyzer import analyze_email
from .analyzer.report import to_json
from .analyzer.url_analyzer import analyze_url

TEMPLATES = Path(__file__).parent / "templates"


def create_app() -> Flask:
    app = Flask(__name__, template_folder=str(TEMPLATES))

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.post("/analyze")
    def analyze():
        mode = request.form.get("mode", "email")
        content = request.form.get("content", "")
        network = request.form.get("network") == "on"
        upload = request.files.get("file")
        if mode != "url" and upload and upload.filename:
            content = upload.read().decode("utf-8", "replace")
        if mode == "url":
            result = analyze_url(content.strip(), network=network)
            kind = "url"
        else:
            result = analyze_email(content, network=network)
            kind = "email"
        return render_template(
            "result.html", result=result, kind=kind, json_result=to_json(result)
        )

    return app


def main(host: str = "127.0.0.1", port: int = 5000, debug: bool = False) -> None:
    app = create_app()
    app.run(host=host, port=port, debug=debug)


if __name__ == "__main__":
    main()
