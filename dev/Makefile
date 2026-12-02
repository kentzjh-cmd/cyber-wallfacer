# Makefile for the Cyber Wallfacer local development lab.
#
#   make help          list every target
#   make up            start Neo4j, Wazuh and the KVM target
#   make scan          run the SAST scan and refresh the snapshots
#   make verify        run the full white-box loop against the live lab
#
# Every listener binds to 127.0.0.1 or the docker bridge gateway; nothing in
# this lab is reachable from the LAN.

SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

DEV_ROOT := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
REPO_ROOT := $(patsubst %/,%,$(dir $(DEV_ROOT)))
ENV_SH := $(DEV_ROOT)/env.sh

# env.sh is a shell script, so its values are read by sourcing it in a
# subshell instead of including it as a makefile.
envval = $(shell bash -c 'source "$(ENV_SH)" >/dev/null 2>&1; printf "%s" "$$$(1)"' 2>/dev/null)

PYTHON ?= python3
export PYTHONPATH := $(REPO_ROOT)/src

WORKSPACE ?= $(call envval,WORKSPACE_DIR)
LAB_STATE_DIR ?= $(call envval,LAB_STATE_DIR)
SAFELINE_MGT_PORT ?= $(call envval,SAFELINE_MGT_PORT)
SAFELINE_TENGINE_HTTP_PORT ?= $(call envval,SAFELINE_TENGINE_HTTP_PORT)
VM_SSH_PORT ?= $(call envval,VM_SSH_PORT)
VM_APP_HOST_PORT ?= $(call envval,VM_APP_HOST_PORT)
WAF_HOST_HEADER ?= $(call envval,WAF_HOST_HEADER)
LAB_DIRECT_URL ?= $(call envval,LAB_DIRECT_URL)
LAB_WAF_URL ?= $(call envval,LAB_WAF_URL)
COMPOSE ?= $(call envval,COMPOSE)

SEMGREP_OUT := $(WORKSPACE)/sources/code/semgrep.sarif.json
REPORT ?= $(WORKSPACE)/reports/wallfacer-report.json

COMPOSE_ASSETS := $(REPO_ROOT)/src/wallfacer/lab/assets/compose
# The project names match the ones the verification environment templates
# declare, so `make neo4j-up` and `wallfacer lab up` operate on the same
# stacks instead of fighting over the same container names.
NEO4J_COMPOSE := $(COMPOSE) -f $(COMPOSE_ASSETS)/neo4j.compose.yml -p wallfacer-neo4j
WAZUH_COMPOSE := $(COMPOSE) -f $(COMPOSE_ASSETS)/wazuh.compose.yml -p wallfacer-wazuh
WAZUH_CERTS := $(COMPOSE_ASSETS)/wazuh/generate-indexer-certs.yml

.PHONY: help up down status neo4j-up neo4j-down wazuh-up wazuh-down wazuh-certs \
        vm-build vm-up vm-down vm-status vm-ssh target-clone scan pull sync verify close \
        report test lint clean

help: ## Show this help
	@echo "Cyber Wallfacer dev lab targets:"
	@grep -hE '^[a-zA-Z0-9_-]+:.*## .*$$' $(MAKEFILE_LIST) \
		| sed -E 's/^([a-zA-Z0-9_-]+):.*## (.*)$$/\1|\2/' \
		| awk -F'|' '{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'
	@echo ""
	@echo "Workspace: $(WORKSPACE)"

# -- infrastructure ------------------------------------------------------------
neo4j-up: ## Start the Wallfacer Neo4j instance (7475/7688)
	$(NEO4J_COMPOSE) up -d

neo4j-down: ## Stop the Wallfacer Neo4j instance
	$(NEO4J_COMPOSE) down

wazuh-certs: ## Generate the indexer certificates (run once)
	sudo sysctl -w vm.max_map_count=262144
	$(COMPOSE) -f $(WAZUH_CERTS) run --rm generator

wazuh-up: ## Start the Wazuh manager and indexer
	$(WAZUH_COMPOSE) up -d

wazuh-down: ## Stop the Wazuh stack
	$(WAZUH_COMPOSE) down

up: neo4j-up wazuh-up vm-up ## Start the whole lab

down: vm-down wazuh-down neo4j-down ## Stop the whole lab

status: vm-status ## Show the state of every lab component
	@echo "--- containers ---"
	@docker ps --filter "name=wallfacer-" --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
	@echo "--- waf vs target ---"
	@printf 'waf    : '; curl -s -o /dev/null -w '%{http_code}\n' \
		-H "Host: $(WAF_HOST_HEADER)" "$(LAB_WAF_URL)/rest/products/search?q=test" || true
	@printf 'direct : '; curl -s -o /dev/null -w '%{http_code}\n' \
		"$(LAB_DIRECT_URL)/rest/products/search?q=test" || true

# -- KVM target ----------------------------------------------------------------
vm-build: ## Build the KVM target image (downloads a cloud image on first run)
	$(DEV_ROOT)/vm/build-vm.sh

vm-up: ## Boot the KVM target
	$(DEV_ROOT)/vm/vmctl.sh start

vm-down: ## Stop the KVM target
	$(DEV_ROOT)/vm/vmctl.sh stop

vm-status: ## Show the KVM target state
	@$(DEV_ROOT)/vm/vmctl.sh status || true

vm-ssh: ## Open an SSH session into the KVM target
	@$(DEV_ROOT)/vm/vmctl.sh ssh $(SSH_ARGS)

# -- analysis ------------------------------------------------------------------
target-clone: ## Fetch the target source checkout into the workspace
	$(DEV_ROOT)/target/clone-target.sh

scan: target-clone ## Run the SAST scan over the target source tree
	$(DEV_ROOT)/sast/run-semgrep.sh

pull: ## Pull fresh WAF/EDR snapshots from the live control planes
	$(PYTHON) -m wallfacer.cli source pull --workspace $(WORKSPACE)

sync: ## Re-sync every workspace source into the security graph
	$(PYTHON) -m wallfacer.cli source sync --workspace $(WORKSPACE)

verify: scan pull sync ## Full white-box loop: SAST -> graph -> live probe
	@mkdir -p $(dir $(REPORT))
	$(PYTHON) -m wallfacer.cli run --workspace $(WORKSPACE) \
		--verify --sandbox live --format json > $(REPORT)
	@echo "report written to $(REPORT)"

close: verify ## Verify and record a proof of closure for every chain
	@mkdir -p $(dir $(REPORT))
	$(PYTHON) -m wallfacer.cli run --workspace $(WORKSPACE) \
		--verify --close --sandbox live --format json > $(REPORT)
	@echo "closure report written to $(REPORT)"

report: ## Print the chain summary of the last report
	@$(PYTHON) -c "import json,sys; d=json.load(open('$(REPORT)')); \
print(json.dumps(d['workspace']['chain_counts_by_status'], indent=2))" 2>/dev/null \
		|| echo "no report yet, run: make verify"

# -- quality -------------------------------------------------------------------
test: ## Run the offline unit test suite
	cd $(REPO_ROOT) && $(PYTHON) -m unittest discover -s tests -v

lint: ## Run ruff and mypy if they are installed
	cd $(REPO_ROOT) && (ruff check src tests || true)
	cd $(REPO_ROOT) && (mypy src/wallfacer || true)

clean: ## Remove generated reports and the local lab state
	rm -rf $(WORKSPACE)/reports
	rm -rf $(LAB_STATE_DIR)/vm/*.qcow2 $(LAB_STATE_DIR)/vm/snapshots
