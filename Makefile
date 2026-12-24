# `mise install && make check` needs no cluster. test-edge needs Docker, test-kind about 4 GB.
SHELL := bash
RUN := mise exec --
.DEFAULT_GOAL := help
.PHONY: help check lint test-policy validate-schemas validate-nodes validate-charts test-compose test-tiers test-edge test-kind

help: ## List the targets
	@grep -E '^[a-z%-]+:.*##' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/' | expand -t 20

check: lint test-policy validate-schemas validate-nodes validate-charts test-compose test-tiers ## Everything that needs no cluster (use -j)

lint: ## yamllint and shellcheck
	$(RUN) yamllint -s .
	git ls-files -z -- '*.sh' 'clusters/netcup-compose/oikos-compose' 'clusters/netcup-compose/finance-alerts/finance-alerts' ':!legacy' | xargs -0 $(RUN) shellcheck

test-policy: ## Kyverno tests, OPA tests (at least 90% coverage), alert rule tests
	$(RUN) scripts/check-kyverno-version.sh
	$(RUN) kyverno test policies/kyverno/tests --remove-color
	$(RUN) opa fmt --list --fail policies/opa/modulo-edge
	$(RUN) opa test policies/opa/modulo-edge --ignore '*.yaml' --coverage --threshold 90 >/dev/null
	cd infrastructure/60-observability-dr/monitoring/prometheus/tests && $(RUN) promtool test rules workflow-alerts.test.yml platform-alerts.test.yml
	cd infrastructure/60-observability-dr/dr-verify && $(RUN) promtool test rules alert_test.yml

validate-schemas: ## Build every kustomization, strict schema check
	$(RUN) scripts/validate-schemas.sh

validate-nodes: ## OpenTofu and Talos machine configs
	$(RUN) scripts/validate-nodes.sh

validate-charts: ## Render every pinned chart with our values
	$(RUN) python3 scripts/render-charts.py

test-compose: ## Unit tests of the single-server deployment, hosts and plugin release tool
	python3 -m unittest discover -s clusters/netcup-compose/tests
	python3 -m unittest discover -s apps/noesis -p '*_test.py'
	python3 clusters/netcup-compose/tests/verify-noesis-lifecycle.py
	python3 hosts/personal/verify-personal-infra.py
	node --test apps/modulo/marketplace/test-marketplace-deployment.mjs >/dev/null

test-tiers: ## Server tiers without containers: budgets, Compose files, slots, approvals, secrets
	$(RUN) python3 ops/oikosctl profile-check --lint
	$(RUN) python3 ops/oikosctl secret-scan
	$(RUN) python3 -m unittest discover -s tests/tiers

test-edge: ## Envoy and OPA end to end with forged and valid tokens
	$(RUN) tests/edge/sign-in-theme.sh
	$(RUN) tests/edge/dns-certificate.sh
	$(RUN) tests/edge/e2e.sh
	$(RUN) tests/edge/noesis-agent.sh

test-kind: ## Admission policies on a real API server
	$(RUN) tests/cluster/admission.sh

test-cluster-%: ## One script from tests/cluster/, for example test-cluster-admission
	$(RUN) tests/cluster/$*.sh
