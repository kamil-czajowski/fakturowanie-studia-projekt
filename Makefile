# Invoice Service - developer and security workflow.  `make help` lists all targets.
SHELL := /bin/bash
PYTHON ?= python3
VENV := .venv
BIN := $(VENV)/bin
IMAGE ?= invoice-service:local
REPORTS := reports
INVOICE_HTTP_PORT ?= 8000
GRAFANA_PORT ?= 3000
API_URL := http://127.0.0.1:$(INVOICE_HTTP_PORT)
MONITORING := docker compose -f docker-compose.yml -f docker-compose.monitoring.yml

# Security tooling runs in containers pinned by digest (same images as in CI).
SEMGREP_IMAGE := semgrep/semgrep:1.183.0@sha256:2e45517a85e13a9cca14a2a00df6bb48affd66b8ebfae1b0991cd57578362fb0
TRIVY_IMAGE := ghcr.io/aquasecurity/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
GITLEAKS_IMAGE := ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
HADOLINT_IMAGE := ghcr.io/hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d

# Local runs read secrets from ./secrets (same file-based mechanism as Docker secrets).
LOCAL_ENV := INVOICE_SECRETS_DIR=secrets INVOICE_DATABASE_PATH=var/invoices.db \
	INVOICE_STORAGE_DIR=var/invoices INVOICE_SEED_DEMO_DATA=true

# KSeF runs use their own database: demo companies get random tax numbers there, because the
# test environment is shared and rejects a repeated seller NIP + invoice number.
KSEF_ENV := INVOICE_KSEF_ENV=test INVOICE_DATABASE_PATH=var/ksef/invoices.db \
	INVOICE_STORAGE_DIR=var/ksef/invoices

.DEFAULT_GOAL := help
.PHONY: help install lock secrets dev dev-ksef ksef-worker compose-up-ksef run vuln-run test test-mvp lint sast sast-mvp sca secret-scan \
	docker-build docker-scan iac-scan scan compose-up compose-down redteam clean \
	monitoring-up monitoring-down demo-traffic demo-attacks

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install: ## Create .venv and install hash-pinned dependencies
	$(PYTHON) -m venv $(VENV)
	$(BIN)/pip install --require-hashes -r requirements-dev.txt

lock: ## Regenerate requirements*.txt (pinned + SHA-256 hashes) from *.in
	$(BIN)/pip install pip-tools
	$(BIN)/pip-compile --generate-hashes --strip-extras --no-emit-index-url -o requirements.txt requirements.in
	$(BIN)/pip-compile --generate-hashes --strip-extras --no-emit-index-url -o requirements-dev.txt requirements-dev.in

secrets: ## Generate local secrets in ./secrets (git-ignored)
	@install -d -m 700 secrets  # other local users cannot reach the files
	@test -s secrets/invoice_jwt_secret || $(PYTHON) -c "import secrets; print(secrets.token_urlsafe(48), end='')" > secrets/invoice_jwt_secret
	@test -s secrets/invoice_demo_password || $(PYTHON) -c "import secrets; print(secrets.token_urlsafe(18), end='')" > secrets/invoice_demo_password
	@test -s secrets/grafana_admin_password || $(PYTHON) -c "import secrets; print(secrets.token_urlsafe(18), end='')" > secrets/grafana_admin_password
	@chmod 700 secrets
	@chmod 644 secrets/invoice_* secrets/grafana_*  # compose bind-mounts each file; container users must read it
	@echo "Demo users: anna, bartek, celina | password: $$(cat secrets/invoice_demo_password)"
	@echo "Grafana: admin | password: $$(cat secrets/grafana_admin_password)"

dev: secrets ## Run the secure API with Swagger UI on http://127.0.0.1:8000/docs
	@mkdir -p var
	$(LOCAL_ENV) INVOICE_APP_ENV=development $(BIN)/python -m app

dev-ksef: secrets ## Like `dev`, with sending to the KSeF TEST environment enabled
	@mkdir -p var/ksef
	$(LOCAL_ENV) $(KSEF_ENV) INVOICE_APP_ENV=development $(BIN)/python -m app

ksef-worker: ## Send the invoices queued in `dev-ksef` to KSeF TEST (second terminal)
	@mkdir -p var/ksef
	$(KSEF_ENV) INVOICE_APP_ENV=development $(BIN)/python -m app ksef-worker

run: secrets ## Run the secure API production-like (staging) on http://127.0.0.1:8000
	@mkdir -p var
	$(LOCAL_ENV) INVOICE_APP_ENV=staging $(BIN)/python -m app

vuln-run: ## Run the INTENTIONALLY VULNERABLE Phase 1 MVP on http://127.0.0.1:8001
	$(BIN)/uvicorn invoice_mvp:app --app-dir phase1-vulnerable --host 127.0.0.1 --port 8001

test: ## Functional + security regression tests with coverage gate
	$(BIN)/pytest --cov --cov-report=term-missing

test-mvp: ## Prove that the Phase 1 MVP works functionally
	$(BIN)/pytest phase1-vulnerable -q -W ignore

lint: ## Ruff (lint + format), mypy --strict, Trojan Source guard
	$(BIN)/ruff check app tests redteam tools demo
	$(BIN)/ruff format --check app tests redteam tools demo
	$(BIN)/mypy
	$(BIN)/python tools/check_invisible_chars.py

sast: ## SAST of the secure code: Bandit + Semgrep (OWASP Top 10 rules)
	@mkdir -p $(REPORTS)
	$(BIN)/bandit -c pyproject.toml -r app
	docker run --rm -v "$(CURDIR):/src:ro" -w /src $(SEMGREP_IMAGE) semgrep scan --metrics=off --error \
		--config p/python --config p/owasp-top-ten --config p/security-audit --config p/jwt --config p/secrets app

sast-mvp: ## SAST of the Phase 1 MVP (expected to report findings)
	-$(BIN)/bandit -r phase1-vulnerable/invoice_mvp.py
	-docker run --rm -v "$(CURDIR):/src:ro" -w /src $(SEMGREP_IMAGE) semgrep scan --metrics=off \
		--config p/python --config p/owasp-top-ten --config p/security-audit --config p/jwt phase1-vulnerable

# CVE-2026-137940: accepted risk, no fixed Pillow release yet (docs/RAPORT.md, 5.5)
sca: ## Dependency audit (known CVEs) of the hash-pinned lock file
	$(BIN)/pip-audit --strict --disable-pip --no-deps --require-hashes \
		--ignore-vuln CVE-2026-137940 -r requirements.txt

secret-scan: ## Gitleaks over the whole git history
	docker run --rm --user "$$(id -u):$$(id -g)" -e HOME=/tmp -e GIT_CONFIG_COUNT=1 \
		-e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/repo \
		-v "$(CURDIR):/repo:ro" $(GITLEAKS_IMAGE) git /repo --redact --no-banner --verbose

docker-build: ## Build the hardened image
	docker build --build-arg VERSION=$$(git describe --always --dirty) --build-arg VCS_REF=$$(git rev-parse HEAD) -t $(IMAGE) .

docker-scan: docker-build ## Trivy image scan (fails on fixable HIGH/CRITICAL)
	@mkdir -p $(REPORTS)
	docker save $(IMAGE) -o $(REPORTS)/image.tar
	docker run --rm -v "$(CURDIR)/$(REPORTS):/work" $(TRIVY_IMAGE) image --input /work/image.tar \
		--scanners vuln,secret --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1
	@rm -f $(REPORTS)/image.tar

iac-scan: ## Misconfiguration scan: Hadolint + Trivy config (Dockerfile, compose, workflows)
	docker run --rm -i $(HADOLINT_IMAGE) hadolint - < Dockerfile
	docker run --rm -v "$(CURDIR):/src:ro" $(TRIVY_IMAGE) config --exit-code 1 --severity MEDIUM,HIGH,CRITICAL /src

scan: lint sast sca secret-scan iac-scan docker-scan ## Everything the CI pipeline gates on

compose-up: secrets ## Start the hardened container (read-only, non-root, no capabilities)
	docker compose up --build -d
	@echo "API: http://127.0.0.1:8000  (docker compose logs -f api)"

compose-up-ksef: secrets ## Start the API and the KSeF TEST worker as two hardened containers
	INVOICE_KSEF_ENV=test docker compose -p invoice-service-ksef --profile ksef up --build -d
	@echo "API: http://127.0.0.1:8000  (docker compose -p invoice-service-ksef logs -f ksef-worker)"

compose-down: ## Stop the containers (keeps the data volumes)
	docker compose down
	docker compose -p invoice-service-ksef --profile ksef down

monitoring-up: secrets ## Start API + Grafana/Loki/Alloy (dashboard on http://127.0.0.1:3000)
	$(MONITORING) up --build -d
	@echo "API:     $(API_URL)"
	@echo "Grafana: http://127.0.0.1:$(GRAFANA_PORT)  (admin / $$(cat secrets/grafana_admin_password))"

monitoring-down: ## Stop the API and the monitoring stack (keeps data volumes)
	$(MONITORING) down

demo-traffic: ## Simulate accountants issuing and downloading invoices (feeds the dashboard)
	INVOICE_DEMO_PASSWORD="$$(cat secrets/invoice_demo_password)" $(BIN)/python demo/generate_traffic.py --url $(API_URL)

demo-attacks: ## Run the red-team attacks against the secure API only (security panels light up)
	INVOICE_DEMO_PASSWORD="$$(cat secrets/invoice_demo_password)" $(BIN)/python redteam/attack_demo.py --only secure --secure-url $(API_URL)

redteam: ## Run the attack suite against MVP (:8001) and the secure API (:8000)
	INVOICE_DEMO_PASSWORD="$$(cat secrets/invoice_demo_password)" $(BIN)/python redteam/attack_demo.py

clean: ## Remove local runtime data, caches and reports
	rm -rf var $(REPORTS) .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov
	rm -rf phase1-vulnerable/invoices.db phase1-vulnerable/storage
