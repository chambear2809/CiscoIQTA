APP := CiscoIQTA
PYTHON ?= python3

.PHONY: test package package-check splunk-smoke splunk-smoke-clean splunk-e2e splunk-e2e-clean clean

test:
	$(PYTHON) -m unittest discover -s tests -v

package-check:
	$(PYTHON) tests/package_check.py

package:
	$(PYTHON) tests/package_check.py --write

splunk-smoke: package
	npm ci --prefix tests/splunk_smoke_ui --registry=https://registry.npmjs.org
	$(PYTHON) tests/splunk_smoke.py

splunk-smoke-clean:
	$(PYTHON) tests/splunk_smoke.py --clean

splunk-e2e: package
	npm ci --prefix tests/splunk_smoke_ui --registry=https://registry.npmjs.org
	$(PYTHON) tests/splunk_e2e.py

splunk-e2e-clean:
	$(PYTHON) tests/splunk_e2e.py --clean

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
