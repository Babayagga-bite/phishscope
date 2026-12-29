.PHONY: install test demo web email help

help:
	@echo "make install  - instala las dependencias"
	@echo "make test     - ejecuta la batería de pruebas"
	@echo "make demo     - analiza los correos de ejemplo"
	@echo "make web      - arranca la interfaz web en http://127.0.0.1:5000"
	@echo "make email    - analiza samples/phishing_paypal.eml"

install:
	python3 -m pip install -r requirements.txt

test:
	PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q

demo:
	python3 -m phishscope.cli demo

web:
	python3 -m phishscope.cli web

email:
	python3 -m phishscope.cli email samples/phishing_paypal.eml
