# The suites of the CI workflow (.github/workflows/ci.yml), runnable on any
# machine with Python 3 and bash, so a change is checked before it is pushed.
SCRIPTS := plugins/aws-secure-ops/skills/aws-secure-ops/scripts
PYTHON ?= python3

.PHONY: test
test:
	cd $(SCRIPTS) && $(PYTHON) -m py_compile ./*.py
	$(PYTHON) -m json.tool .claude-plugin/marketplace.json >/dev/null
	$(PYTHON) -m json.tool plugins/aws-secure-ops/.claude-plugin/plugin.json >/dev/null
	$(PYTHON) -m json.tool plugins/aws-secure-ops/.codex-plugin/plugin.json >/dev/null
	$(PYTHON) -m json.tool plugins/aws-secure-ops/hooks/hooks.json >/dev/null
	cd $(SCRIPTS) && $(PYTHON) test-plugin-packaging.py
	cd $(SCRIPTS) && $(PYTHON) run-corpus.py
	cd $(SCRIPTS) && $(PYTHON) test-gate-properties.py
	cd $(SCRIPTS) && bash test-classify-aws-command.sh
	cd $(SCRIPTS) && bash test-gate-hardening.sh
	cd $(SCRIPTS) && bash test-evasion-corpus.sh
	cd $(SCRIPTS) && bash test-shim.sh
	cd $(SCRIPTS) && bash test-run-gate.sh
	cd $(SCRIPTS) && $(PYTHON) test-hook-dispatch.py
	cd $(SCRIPTS) && $(PYTHON) test-codex-readonly.py
	cd $(SCRIPTS) && $(PYTHON) test-doctor-policy.py
