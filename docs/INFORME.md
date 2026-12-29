# Informe de la Práctica 1

## PhishScope: analizador de correos y enlaces de phishing

**Autor:** Manuel Alexander Roca Gonzalez
**Modalidad:** práctica individual
**Asignatura:** Desarrollo de una herramienta con inteligencia artificial
**Fecha:** diciembre de 2026

---

## 1. Idea y justificación

El phishing sigue siendo uno de los vectores de ataque más utilizados: según los
informes anuales de la industria, la mayoría de las brechas de seguridad empiezan con
un correo que engaña a la persona que lo recibe. Las víctimas potenciales no siempre
tienen a mano herramientas que les digan *por qué* un mensaje es sospechoso.

**PhishScope** es una herramienta en Python que analiza el código fuente de un correo
(`.eml`) o una URL y devuelve una **puntuación de riesgo de 0 a 100** junto con la lista
de indicadores que la justifican. La idea es doble:

- **Útil:** cualquier persona puede pegar un correo dudoso y entender qué señales lo
  hacen sospechoso (dominio suplantado, enlace engañoso, adjunto ejecutable...).
- **Didáctica:** muestra, indicador a indicador, cómo se construye un veredicto, en
  lugar de dar un simple «peligro / no peligro».

Se eligió este proyecto frente a otras ideas de la lista porque combina seguridad
informática con una interfaz sencilla, es completamente verificable con correos de
prueba y se puede demostrar en pocos minutos.

## 2. Objetivos

**Objetivo general:** desarrollar una herramienta funcional de análisis de phishing
con ayuda de la inteligencia artificial, documentada y versionada con Git.

**Objetivos específicos:**

1. Analizar correos `.eml`: cabeceras, autenticación (SPF/DKIM/DMARC), cuerpo HTML,
   enlaces y adjuntos.
2. Analizar URLs de forma independiente: IP como host, punycode, marcas fuera del
   dominio registrado, acortadores, TLDs abusados, credenciales camufladas...
3. Diseñar un modelo de puntuación transparente (pesos por indicador) y un nivel de
   riesgo cualitativo.
4. Ofrecer una CLI y una interfaz web para usar la herramienta.
5. Cubrir el núcleo con pruebas automáticas (pytest).
6. Publicar el proyecto en GitHub con historial de commits y documentación.

## 3. Tecnologías utilizadas

| Tecnología | Uso en el proyecto |
|---|---|
| **Python 3.13** | Lenguaje principal. |
| **Flask 3** | Interfaz web y plantillas Jinja. |
| **pytest** | Pruebas automáticas (21 tests). |
| **Git / GitHub** | Control de versiones y publicación del repositorio. |
| **HTML + CSS** | Interfaz web (tema oscuro, sin dependencias externas). |
| **IA (asistente de código)** | Apoyo al diseño, desarrollo, pruebas y documentación. |

No se usan dependencias más allá de Flask (y pytest para las pruebas): el análisis de
correos se apoya en la biblioteca estándar (`email`, `html.parser`, `urllib`,
`ipaddress`, `socket`).

## 4. Arquitectura y organización del código

```
phishscope/
├── phishscope/
│   ├── analyzer/
│   │   ├── indicators.py      # Finding: hallazgo + puntuación + nivel
│   │   ├── url_analyzer.py    # reglas de URLs
│   │   ├── email_analyzer.py  # reglas de correos
│   │   └── report.py          # salidas texto / JSON / HTML
│   ├── templates/            # interfaz web (base, index, result)
│   ├── cli.py                # subcomandos: email, url, web, demo
│   ├── web.py                # aplicación Flask
│   └── __main__.py           # permite `python -m phishscope`
├── samples/                  # 3 correos de ejemplo (2 phishing, 1 legítimo)
├── tests/                    # tests de URLs, correos y web
├── docs/                     # este informe y el guion del vídeo
└── Makefile                  # atajos: install, test, demo, web
```

La separación es intencionada: **cada analizador produce hallazgos
(`Finding`) independientes** y la puntuación es una función pura sobre ellos
(`indicators.total_score`). Añadir una regla nueva solo requiere añadir un indicador en
el analizador correspondiente.

## 5. Funcionalidades

### 5.1 Análisis de correos (`email`)

- Extrae asunto, remitente real, `Reply-To`, `Return-Path` y resultados de
  autenticación de la cabecera `Authentication-Results`.
- Detecta **suplantación de marca** en el nombre mostrado comparándolo con el dominio
  registrado del remitente.
- Señala **incoherencias** entre remitente, `Reply-To` y `Return-Path`.
- Interpreta **SPF, DKIM y DMARC** (fail/softfail) y avisa si la cabecera no existe.
- Busca **palabras de presión** en el asunto y el cuerpo.
- Compara el **texto visible de los enlaces con su destino real** en el HTML.
- Detecta **formularios que piden contraseña** y **adjuntos ejecutables**.
- Analiza todas las URLs del cuerpo con el motor de URLs.

### 5.2 Análisis de URLs (`url`)

- Host con IP (pública o privada), punycode, acortadores, TLD sospechoso, puerto no
  habitual, URL larga, enlaces a ejecutables, esquemas `javascript:`/`data:`.
- Marca conocida fuera del dominio registrado y credenciales camufladas `usuario@host`.
- Opcionalmente (`--network`) resuelve el dominio por DNS para detectar dominios
  inexistentes o que apuntan a IPs privadas.

### 5.3 Salidas

- **Terminal:** informe legible con barra de riesgo e indicadores.
- **JSON:** `--json`, pensado para integrarse en otros scripts.
- **HTML:** `--html informe.html`, informe autónomo.
- **Interfaz web:** formulario para pegar el correo, subir un `.eml` o analizar una URL.

### 5.4 Códigos de salida

La CLI devuelve `1` si el nivel es Alto o Crítico, lo que permite encadenarla en
automatizaciones, y `0` en el resto de casos.

## 6. Modelo de detección y puntuación

Cada indicador aporta puntos; la suma se recorta a un máximo de 100:

| Nivel | Rango |
|---|---|
| Bajo | 0 – 24 |
| Medio | 25 – 49 |
| Alto | 50 – 74 |
| Crítico | 75 – 100 |

### Indicadores de correo

| Indicador | Puntos |
|---|---|
| DMARC falla | +15 |
| SPF falla | +12 |
| DKIM falla | +8 |
| Sin cabecera `Authentication-Results` | +5 |
| Suplantación de marca en el nombre mostrado | +15 |
| Nombre mostrado con otra dirección de correo | +10 |
| `Reply-To` distinto del remitente | +10 |
| `Return-Path` distinto del remitente | +5 |
| Asunto con palabras de presión | hasta +10 |
| Cuerpo con palabras de presión | hasta +10 |
| Enlace engañoso (texto ≠ destino) | +25 por enlace, máx. +30 |
| Formulario que pide contraseña | +10 |
| Adjunto ejecutable | +20 |
| Enlaces sospechosos (30 % del peor enlace puntuado) | hasta +30 |

### Indicadores de URL

| Indicador | Puntos |
|---|---|
| Esquema `javascript:` / `data:` | +30 |
| Credenciales camufladas (`usuario@host`) | +25 |
| Marca fuera del dominio registrado | +25 |
| Host con dirección IP | +20 |
| Dominio punycode | +20 |
| Enlace a archivo ejecutable | +15 |
| Acortador de enlaces | +10 |
| TLD habitualmente abusado | +10 |
| IP privada / loopback | +10 |
| Resuelve a IP privada (`--network`) | +10 |
| Sin HTTPS | +5 |
| Demasiados subdominios | +5 |
| URL inusualmente larga | +5 |
| Puerto no habitual | +5 |
| Dominio sin resolución DNS (`--network`) | +5 |

Los pesos son heurísticos: se calibraron con los tres correos de ejemplo (una
newsletter legítima que puntúa 0, un correo con adjunto ejecutable que puntúa 52 y un
PayPal falso que puntúa 100).

## 7. Instrucciones de instalación y uso

Requisitos: Python 3.10+ y Git.

```bash
git clone https://github.com/Babayagga-bite/phishscope
cd phishscope
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

```bash
# Análisis de un correo
python3 -m phishscope.cli email samples/phishing_paypal.eml

# Análisis de una URL
python3 -m phishscope.cli url "http://paypal.com@evil.example/"

# Informe JSON / HTML
python3 -m phishscope.cli email samples/phishing_paypal.eml --json
python3 -m phishscope.cli email samples/phishing_paypal.eml --html informe.html

# Interfaz web
python3 -m phishscope.cli web      # http://127.0.0.1:5000

# Pruebas
make test
```

**Cómo obtener el `.eml` de un correo:** en Gmail, «Mostrar original»; en
Thunderbird, «Guardar como» → `.eml`; en Outlook, «Guardar como» → formato MSG se
convierte antes a EML.

## 8. Pruebas

La batería (`make test`) cubre:

- **URLs:** dominio registrable (incluido `.co.uk`), URL limpia, IP, punycode,
  marca en subdominio, credenciales camufladas, acortador, HTTP sin cifrar y URL
  inválida.
- **Correos:** el phishing puntúa ≥ 50, la newsletter < 25, extracción de asunto y
  remitente, enlace engañoso, suplantación de marca, formulario de contraseña,
  adjunto, y serialización JSON.
- **Web:** portada y los dos modos de análisis responden 200.

Resultado: **21 tests superados** (`21 passed`).

## 9. Uso de la inteligencia artificial en el desarrollo

Esta práctica se llevó a cabo con un asistente de IA integrado en el flujo de trabajo,
usándolo como pareja de programación:

1. **Diseño:** se compararon varias ideas (analizador de logs, OSINT, configuraciones)
   y se eligió la de phishing por su relación utilidad/alcance.
2. **Desarrollo:** la IA propuso la estructura modular (analizadores → hallazgos →
   puntuación → informes) y escribió la primera versión de los módulos.
3. **Verificación:** cada cambio se ejecutó y se comprobó con pruebas reales; los
   pesos se ajustaron con los resultados de los correos de ejemplo.
4. **Documentación:** este informe y el guion del vídeo también se redactaron con
   apoyo de la IA a partir del código final.

La IA no sustituye la revisión: todo el código se ejecutó, se probó y se corrigió
antes de darlo por bueno.

## 10. Reparto del trabajo

Al ser una práctica **individual**, Manuel Alexander Roca Gonzalez es responsable de:

| Tarea | Persona |
|---|---|
| Idea, diseño y arquitectura | Manuel Alexander Roca Gonzalez |
| Desarrollo de los analizadores | Manuel Alexander Roca Gonzalez (con asistencia de IA) |
| Interfaz web y CLI | Manuel Alexander Roca Gonzalez (con asistencia de IA) |
| Pruebas y corrección de errores | Manuel Alexander Roca Gonzalez |
| Documentación y vídeo | Manuel Alexander Roca Gonzalez |

## 11. Despliegue en producción (opcional)

No se ha realizado el despliegue. Si se hiciera, la propuesta sería un VPS de
Hetzner (≈ 5 €/mes) con:

```bash
# En el servidor
git clone https://github.com/Babayagga-bite/phishscope && cd phishscope
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
gunicorn -w 2 -b 127.0.0.1:8000 "phishscope.web:create_app()"
```

con un servicio `systemd` para mantenerlo vivo y un Nginx delante como proxy inverso
con HTTPS. La herramienta solo acepta correos y URLs pegados por el usuario, así que
el despliegue no requeriría más medidas que limitar el tamaño de las peticiones.

## 12. Conclusiones y líneas futuras

PhishScope cumple los objetivos: analiza correos y URLs reales, explica cada
indicador, ofrece CLI y web, está cubierto por tests y documentado. El enfoque
heurístico es transparente y fácil de ampliar.

Líneas futuras:

- Listas de reputación (VirusTotal, PhishTank) para enlaces, con API opcional.
- Comprobación de edad del dominio mediante whois.
- Extracción de imágenes QR del correo (quishing).
- Exportación del informe a PDF y un pequeño panel histórico.

## 13. Bibliografía

- Documentación de Flask: <https://flask.palletsprojects.com>
- RFC 5321/5322 (formato de correo), RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC).
- OWASP: *Phishing* y *Email Security Cheat Sheet*: <https://owasp.org>
- Módulo `email` de la biblioteca estándar de Python: <https://docs.python.org/3/library/email.html>
