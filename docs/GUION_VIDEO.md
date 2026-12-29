# Guion del vídeo de presentación

Duración objetivo: **5 minutos**. Práctica individual, así que graba tú solo/a:
puedes usar OBS, la grabadora de GNOME o una llamada de Discord grabada.

## Preparación (antes de grabar)

```bash
cd phishscope
source .venv/bin/activate
python3 -m phishscope.cli demo
python3 -m phishscope.cli web    # y abre http://127.0.0.1:5000
```

Ten abierto también el repositorio en GitHub y el informe.

## Escaleta

### 0:00 – 0:20 · Presentación

> «Hola, soy [nombre], y esta es mi práctica 1: PhishScope, un analizador de correos
> y enlaces de phishing desarrollado con ayuda de inteligencia artificial.»

### 0:20 – 0:50 · Problema y justificación

- Qué es el phishing y por qué es un problema real.
- «Quería una herramienta que no solo diga si un correo es peligroso, sino que
  explique *por qué*.»

### 0:50 – 2:30 · Demo en vivo

1. Terminal: `python3 -m phishscope.cli demo` → los tres correos de ejemplo.
2. Terminal: `python3 -m phishscope.cli email samples/phishing_paypal.eml` → recorre
   los indicadores (dominio suplantado, SPF/DKIM/DMARC fallidos, enlace engañoso,
   formulario de contraseña).
3. Terminal: `python3 -m phishscope.cli url "http://paypal.com@evil.example/"` →
   explica el truco de las credenciales en la URL.
4. Web: pega el correo del ejemplo, muestra la puntuación y el JSON; luego analiza
   una URL.
5. (Opcional) `--html informe.html` y enseña el informe.

### 2:30 – 3:30 · Tecnologías y arquitectura

- Python 3, Flask, pytest, Git/GitHub.
- Explica la estructura: analizadores → hallazgos → puntuación → informes.
- Menciona la tabla de pesos: «cada indicador suma puntos y el total se recorta a 100:
  Bajo, Medio, Alto o Crítico».

### 3:30 – 4:20 · Uso de la IA

- Cómo se usó el asistente: comparar ideas, proponer la arquitectura, escribir el
  primer código, redactar los tests y la documentación.
- Qué revisé yo: ejecuté todo, ajusté pesos y corregí errores con los tests.

### 4:20 – 5:00 · Conclusiones

- «Es una herramienta pequeña pero completa: útil, verificable y fácil de ampliar.»
- Líneas futuras: reputación de enlaces, whois, QR del correo.
- Despedida y gracias.

## Checklist antes de entregar

- [ ] El vídeo muestra la herramienta **funcionando** (no solo diapositivas).
- [ ] Se explican el proyecto y las tecnologías.
- [ ] Se menciona el uso de la IA.
- [ ] Todos los integrantes aparecen (aquí, práctica individual: tú).
- [ ] El ZIP incluye el código y las instrucciones.
- [ ] El repositorio de GitHub tiene enlace público y commits propios.
- [ ] El informe está subido a Google Classroom.
