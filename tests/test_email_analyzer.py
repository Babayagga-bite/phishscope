"""Pruebas del analizador de correos."""

from pathlib import Path

from phishscope.analyzer.email_analyzer import analyze_email
from phishscope.analyzer.report import render_html_report, to_dict, to_json

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def load(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


def codes(result):
    return {f.code for f in result.findings}


def test_phishing_sample_is_high_risk():
    result = analyze_email(load("phishing_paypal.eml"))
    assert result.score >= 50, [(f.code, f.points) for f in result.findings]
    assert result.level in ("Alto", "Crítico")


def test_legit_sample_is_low_risk():
    result = analyze_email(load("legit_newsletter.eml"))
    assert result.score < 25, [(f.code, f.points) for f in result.findings]


def test_subject_and_sender_extracted():
    result = analyze_email(load("phishing_paypal.eml"))
    assert "suspendida" in result.subject.lower()
    assert result.sender_domain == "paypal-verificacion.xyz"


def test_link_mismatch_detected():
    result = analyze_email(load("phishing_paypal.eml"))
    assert "mail_link_mismatch" in codes(result)


def test_brand_impersonation_detected():
    result = analyze_email(load("phishing_paypal.eml"))
    assert "mail_brand_display" in codes(result)


def test_password_form_detected():
    result = analyze_email(load("phishing_paypal.eml"))
    assert "mail_password_form" in codes(result)


def test_dangerous_attachment_detected():
    result = analyze_email(load("phishing_attachment.eml"))
    assert "mail_dangerous_attachment" in codes(result)
    assert any(a.endswith(".exe") for a in result.attachments)


def test_json_serializable():
    result = analyze_email(load("phishing_paypal.eml"))
    data = to_dict(result)
    assert data["score"] == result.score
    assert isinstance(to_json(result), str)


def test_html_report_generated():
    result = analyze_email(load("phishing_paypal.eml"))
    report = render_html_report(result, kind="email")
    assert "PhishScope" in report
    assert "Indicadores" in report
    assert "192.0.2.15" in report
