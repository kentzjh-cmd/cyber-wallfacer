.PHONY: hygiene budget install-hooks lint security-lint typecheck arch-guard docs-guard test coverage eval phase0-fetch phase0-eval smoke check

PHASE0_CACHE ?= .cache/owasp-benchmark

hygiene:
	@bad="$$(git ls-files | grep -E '(^|/)\.env\.local$$|(^|/)\.wallfacer/|\.(db|sqlite|pem|key)$$' | grep -v '^\.wallfacer/baseline\.json$$' || true)"; \
	if [ -n "$$bad" ]; then \
		echo "ERROR: Secret or runtime state file is tracked in git:" >&2; \
		printf '%s\n' "$$bad" >&2; \
		exit 1; \
	fi

budget:
	python3 scripts/budget_report.py --strict

install-hooks:
	chmod +x .githooks/pre-commit .githooks/pre-push
	git config core.hooksPath .githooks
	@echo "Git hooks installed (core.hooksPath = .githooks)."

lint:
	ruff check src tests scripts

security-lint:
	ruff check --select S src

typecheck:
	python3 -m mypy src scripts

arch-guard:
	PYTHONPATH=src python3 -m unittest tests/test_architecture_guard.py -v

docs-guard:
	PYTHONPATH=src python3 -m unittest tests/test_documentation_language.py -v
	PYTHONPATH=src python3 -m unittest tests/test_documentation_mirror_parity.py -v

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -q

coverage:
	pytest -q --cov=wallfacer.models --cov=wallfacer.graph --cov=wallfacer.deduction --cov=wallfacer.agentcore --cov=wallfacer.sandbox --cov=wallfacer.closure --cov=wallfacer.service --cov-report=term --cov-fail-under=85

eval:
	PYTHONPATH=src python3 scripts/run_eval.py --baseline benchmarks/eval/baseline.json --fail-on-regression

phase0-fetch:
	python3 scripts/fetch_owasp_benchmark.py --cache-dir $(PHASE0_CACHE)

# Exit code 3 means the run is not comparable to the baseline (the interpreter
# cannot parse the pinned corpus, which needs Python >= 3.12). That is an
# environment gap, not a regression: the gate stays enforced in CI on 3.12,
# and a real regression (exit code 1) still fails everywhere.
phase0-eval:
	@if [ -d "$(PHASE0_CACHE)" ]; then \
		PYTHONPATH=src python3 scripts/eval_phase0.py --cache-dir "$(PHASE0_CACHE)" --baseline benchmarks/phase0/baseline.json --fail-on-regression; \
		status=$$?; \
		if [ $$status -eq 3 ]; then \
			echo "[phase0] SKIPPED: this interpreter cannot parse the pinned corpus (needs Python >= 3.12); the ratchet is enforced in CI on 3.12"; \
			exit 0; \
		fi; \
		exit $$status; \
	else \
		echo "[phase0] cache missing - run 'make phase0-fetch' (requires network)"; \
	fi

smoke:
	PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --verify --close --format json > /dev/null && git diff --exit-code examples/orders-benchmark/wallfacer.yaml

check: hygiene budget lint security-lint typecheck arch-guard docs-guard test coverage eval phase0-eval smoke
