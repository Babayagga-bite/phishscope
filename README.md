# 🐟 PhishScope

**Analizador de correos y enlaces de phishing** escrito en Python.

PhishScope recibe el código fuente completo de un correo (`.eml`) o una URL sospechosa,
extrae los indicadores típicos de una campaña de phishing y calcula una **puntuación de
riesgo de 0 a 100** con un informe detallado en terminal, JSON o HTML.

> Proyecto de la *Práctica 1: Desarrollo de una herramienta con inteligencia artificial*.

## ¿Qué detecta?

**En correos**

- Suplantación de marca en el nombre mostrado (`PayPal` desde un dominio que no es PayPal).
- `Reply-To` / `Return-Path` distintos del remitente real.
- Fallos de autenticación **SPF**, **DKIM** y **DMARC** (o ausencia de esa cabecera).
- Enlaces engañosos: el texto muestra una URL pero el enlace apunta a otro dominio.
- Formularios que piden contraseña dentro del propio correo.
- Adjuntos ejecutables (`.exe`, `.scr`, `.js`, `.docm`, ...).
- Palabras de presión psicológica («urgente», «suspendida», «verifica», ...).
- Todas las URLs del cuerpo, analizadas con el motor de URLs.

**En URLs**

- Host con dirección IP (pública o privada).
- Dominios punycode (`xn--`) que suplantan caracteres.
- Marcas conocidas fuera del dominio registrado (`paypal.com.login-xyz.xyz`).
- Credenciales camufladas (`http://paypal.com@evil.example`).
- Acortadores, TLDs abusados, falta de HTTPS, puertos raros, archivos ejecutables...
- Con `--network`: resolución DNS (dominio inexistente o que apunta a una IP privada).

## Demo rápida

```bash
python3 -m phishscope.cli demo
```

```
Analizando 3 correos de ejemplo...

  legit_newsletter.eml             0/100  Bajo     Novedades de diciembre
  phishing_attachment.eml         52/100  Alto     Factura adjunta pendiente de pago
  phishing_paypal.eml            100/100  Crítico  URGENTE: Su cuenta ha sido suspendida - Verifiqu
```

## Instalación

Requisitos: Python 3.10 o superior.

```bash
git clone https://github.com/Babayagga-bite/phishscope
cd phishscope
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Uso

### Línea de comandos

```bash
# Analizar un correo guardado como .eml
python3 -m phishscope.cli email samples/phishing_paypal.eml

# Analizar una URL
python3 -m phishscope.cli url "http://paypal.com@evil.example/"

# Salida JSON y informe HTML
python3 -m phishscope.cli email samples/phishing_paypal.eml --json
python3 -m phishscope.cli email samples/phishing_paypal.eml --html informe.html

# Comprobaciones DNS (requiere red)
python3 -m phishscope.cli url ejemplo-sospechoso.xyz --network
```

El código de salida es `1` cuando el resultado es de nivel **Alto** o **Crítico**
(útil para automatizar con scripts).

### Interfaz web

```bash
python3 -m phishscope.cli web
# Abre http://127.0.0.1:5000
```

Permite pegar el correo, subir un `.eml` o analizar una URL, y muestra el resultado
con la puntuación, los indicadores y el JSON completo.

### Pruebas

```bash
make test
# equivalente a: PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q
```

## Cómo se calcula el riesgo

Cada indicador suma puntos y la puntuación final se recorta a 100:

| Nivel     | Rango   |
|-----------|---------|
| Bajo      | 0 – 24  |
| Medio     | 25 – 49 |
| Alto      | 50 – 74 |
| Crítico   | 75 – 100|

La tabla completa de indicadores y pesos está en [`docs/INFORME.md`](docs/INFORME.md).

## Estructura del proyecto

```
phishscope/
├── phishscope/
│   ├── analyzer/
│   │   ├── email_analyzer.py   # análisis de correos
│   │   ├── url_analyzer.py     # análisis de URLs
│   │   ├── indicators.py      # hallazgos y puntuación
│   │   └── report.py          # salidas texto / JSON / HTML
│   ├── templates/             # interfaz web (Flask + Jinja)
│   ├── cli.py                 # línea de comandos
│   └── web.py                 # servidor web
├── samples/                   # correos de ejemplo (legit + phishing)
├── tests/                     # pruebas con pytest
├── docs/                      # informe y guion del vídeo
└── Makefile
```

## Documentación

- [`docs/INFORME.md`](docs/INFORME.md): informe completo de la práctica.
- [`docs/GUION_VIDEO.md`](docs/GUION_VIDEO.md): guion para el vídeo de presentación.

## Aviso

Herramienta educativa: sus heurísticas pueden producir falsos positivos y no
sustituye el criterio de un analista. Analiza solo correos y enlaces de los que
puedas disponer legítimamente.
