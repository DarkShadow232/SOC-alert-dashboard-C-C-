# =============================================================================
#  Kestrel SOC - one service, four ways
#
#  make help          list targets
#  make bootstrap     generate .env with unique secrets
#  make up            Stage 2: Compose core stack (nginx + app + PG + Redis)
#  make up-wazuh      Stage 2: core stack + Wazuh indexer/manager
#  make k8s-up        Stage 4: hybrid overlay in minikube
#  make k8s-standalone Stage 3: everything in minikube
#  make test          Python test suite + lint
# =============================================================================
SHELL := /bin/bash
COMPOSE := docker compose
VERSION := $(shell cat VERSION)
IMAGE := kestrel/soc-dashboard:$(VERSION)
K8S_OVERLAY ?= hybrid

.DEFAULT_GOAL := help

.PHONY: help bootstrap creds build up down restart ps logs shell up-wazuh down-wazuh \
        up-wazuh-ui certs demo test lint fmt smoke measure backup rotate-wazuh \
        k8s-secrets k8s-build k8s-up k8s-standalone k8s-down k8s-status \
        vm-install client-install clean

help: ## Show this help
	@echo "Kestrel SOC $(VERSION)"
	@echo
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

# ---------------------------------------------------------------- lifecycle --
bootstrap: ## Generate .env with strong secrets (refuses to overwrite)
	@./scripts/bootstrap.sh

creds: ## Print demonstration credentials from .env
	@./scripts/creds.sh

build: ## Build the dashboard image
	docker build --tag $(IMAGE) --tag kestrel/soc-dashboard:latest ./dashboard

up: ## Start the core Compose stack (http://localhost:8080)
	@test -f .env || { echo "No .env. Run: make bootstrap"; exit 1; }
	$(COMPOSE) up -d --build
	@echo
	@echo "Kestrel SOC -> http://localhost:8080  (make creds for logins)"

down: ## Stop the core stack (keeps volumes)
	$(COMPOSE) down --remove-orphans

restart: ## Recreate the core stack
	$(COMPOSE) up -d --force-recreate

ps: ## Show container status
	$(COMPOSE) ps

logs: ## Follow core stack logs
	$(COMPOSE) logs -f --tail=120

shell: ## Shell into the dashboard container
	$(COMPOSE) exec dashboard sh

up-wazuh: certs ## Start core + Wazuh indexer/manager (Stage 2 full)
	@test -f .env || { echo "No .env. Run: make bootstrap"; exit 1; }
	$(COMPOSE) --profile wazuh up -d --build
	@echo
	@echo "Wazuh indexer  https://localhost:9200"
	@echo "Wazuh manager  1514/tcp 1515/tcp 55000/tcp"
	@echo "Kestrel UI     http://localhost:8080"

down-wazuh: ## Stop Wazuh tier as well
	$(COMPOSE) --profile wazuh --profile wazuh-ui --profile demo down --remove-orphans

up-wazuh-ui: certs ## Core + Wazuh tier + native Wazuh dashboard on https://localhost:5601
	@test -f .env || { echo "No .env. Run: make bootstrap"; exit 1; }
	$(COMPOSE) --profile wazuh --profile wazuh-ui up -d --build
	@echo
	@echo "Native Wazuh UI  https://localhost:5601  (admin / SecretPassword)"
	@echo "Kestrel UI       http://localhost:8080"

certs: ## Generate Wazuh TLS certificates if missing
	@if [[ ! -f deploy/wazuh/config/certs/root-ca.pem ]]; then \
	  echo "Generating Wazuh certificates..."; \
	  $(COMPOSE) -f deploy/wazuh/generate-certs.yml run --rm generator; \
	  chmod 600 deploy/wazuh/config/certs/*-key.pem 2>/dev/null || true; \
	  chmod 644 deploy/wazuh/config/certs/.gitkeep 2>/dev/null || true; \
	else \
	  echo "Wazuh certificates already present."; \
	fi
	@if [[ ! -f deploy/wazuh/config/wazuh_cluster/authd.pass ]]; then \
	  echo "Generating the authd enrollment secret..."; \
	  openssl rand -base64 24 | tr -d '\n' > deploy/wazuh/config/wazuh_cluster/authd.pass; \
	  chmod 600 deploy/wazuh/config/wazuh_cluster/authd.pass; \
	fi

demo: ## Run the synthetic producer for 60s
	$(COMPOSE) --profile demo run --rm traffic-gen

# -------------------------------------------------------------- quality gate --
test: ## Run pytest and ruff
	cd dashboard && .venv/bin/pytest -q && .venv/bin/ruff check app tests

lint: ## Lint the Python code
	cd dashboard && .venv/bin/ruff check app tests ../../scripts/traffic_gen.py ../../scripts/client_demo_logger.py

fmt: ## Auto-fix lint issues
	cd dashboard && .venv/bin/ruff check --fix app tests ../../scripts/traffic_gen.py ../../scripts/client_demo_logger.py

smoke: ## End-to-end HTTP smoke test
	@./scripts/smoke-test.sh $${BASE:-http://localhost:8080}

measure: ## Capture latency and footprint into docs/measurements-raw.md
	@./scripts/measure.sh $${BASE:-http://localhost:8080}

backup: ## Dump PostgreSQL to backups/
	@./scripts/backup.sh

rotate-wazuh: ## Generate a new bcrypt hash and print rotation steps
	@./scripts/rotate-wazuh-password.sh

# -------------------------------------------------------------- Kubernetes ---
k8s-secrets: ## Build secrets.env for K8S_OVERLAY (hybrid|standalone)
	@./scripts/create-secrets.sh $(K8S_OVERLAY)

k8s-build: ## Build the image and load it into minikube (containerd-safe)
	docker build -t $(IMAGE) -t kestrel/soc-dashboard:latest ./dashboard
	minikube image load $(IMAGE)
	minikube image load kestrel/soc-dashboard:latest

k8s-up: k8s-secrets k8s-build ## Deploy the hybrid overlay
	kubectl apply -k deploy/kubernetes/overlays/$(K8S_OVERLAY)
	kubectl -n kestrel rollout restart deployment/kestrel-dashboard 2>/dev/null || true
	kubectl -n kestrel rollout status deployment/kestrel-dashboard --timeout=180s
	@echo
	@echo "NodePort  http://$$(minikube ip):30080"
	@echo "Ingress   http://kestrel.local  (add to /etc/hosts: $$(minikube ip) kestrel.local)"

k8s-standalone: ## Deploy the standalone overlay (in-cluster PostgreSQL/Redis)
	@$(MAKE) k8s-up K8S_OVERLAY=standalone

k8s-down: ## Delete the Kestrel namespace
	-kubectl delete -k deploy/kubernetes/overlays/$(K8S_OVERLAY) --ignore-not-found
	-kubectl delete namespace kestrel --ignore-not-found

k8s-status: ## Show pods, services and HPA
	kubectl -n kestrel get pods,svc,hpa,pdb -o wide

# --------------------------------------------------------------- VM targets --
vm-install: ## Stage 1 installer (run as root on the server VM)
	sudo ./deploy/vm/install.sh

client-install: ## Install the agent + synthetic workload (MANAGER_IP=...)
	sudo ./deploy/client/install-agent.sh $(MANAGER_IP)

clean: ## Remove build/test artefacts (not .env, not volumes)
	rm -rf dashboard/.pytest_cache dashboard/.ruff_cache dashboard/tests/pytest.db
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
