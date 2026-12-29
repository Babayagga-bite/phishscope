"""Pruebas de la interfaz web."""

from phishscope.web import create_app


def test_index_ok():
    client = create_app().test_client()
    response = client.get("/")
    assert response.status_code == 200


def test_analyze_email_endpoint():
    client = create_app().test_client()
    raw = "From: a@b.com\nSubject: hola\n\nHola"
    response = client.post("/analyze", data={"mode": "email", "content": raw})
    assert response.status_code == 200


def test_analyze_url_endpoint():
    client = create_app().test_client()
    response = client.post("/analyze", data={"mode": "url", "content": "http://192.0.2.15/login"})
    assert response.status_code == 200
