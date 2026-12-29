"""Pruebas del analizador de URLs."""

from phishscope.analyzer.url_analyzer import analyze_url, get_registered_domain


def codes(result):
    return {f.code for f in result.findings}


def test_registered_domain_simple():
    assert get_registered_domain("sub.ejemplo.com") == "ejemplo.com"


def test_registered_domain_multi_suffix():
    assert get_registered_domain("www.ejemplo.co.uk") == "ejemplo.co.uk"


def test_registered_domain_ip():
    assert get_registered_domain("192.0.2.15") == "192.0.2.15"


def test_clean_url_scores_low():
    result = analyze_url("https://github.com/features/actions")
    assert result.score < 25
    assert result.level == "Bajo"


def test_ip_host_flagged():
    result = analyze_url("http://192.0.2.15/login")
    assert "url_ip_host" in codes(result)
    assert result.score >= 20


def test_punycode_flagged():
    result = analyze_url("https://xn--pypal-4ve.com/login")
    assert "url_punycode" in codes(result)


def test_brand_in_subdomain_flagged():
    result = analyze_url("https://paypal.com.secure-login.xyz/session")
    assert "url_brand_subdomain" in codes(result)
    assert result.registered_domain == "secure-login.xyz"


def test_userinfo_trick_flagged():
    result = analyze_url("http://paypal.com@evil.example/")
    assert "url_userinfo" in codes(result)
    assert result.registered_domain == "evil.example"


def test_shortener_flagged():
    result = analyze_url("https://bit.ly/3xYz")
    assert "url_shortener" in codes(result)


def test_http_not_https_flagged():
    result = analyze_url("http://ejemplo.com")
    assert "url_no_https" in codes(result)


def test_invalid_url_does_not_crash():
    result = analyze_url("http:///sin-host")
    assert result.score >= 0
