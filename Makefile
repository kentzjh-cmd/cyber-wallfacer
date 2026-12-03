.PHONY: lint security-lint typecheck arch-guard test coverage eval phase0-fetch phase0-eval smoke check

PHASE0_CACHE ?= .cache/owasp-benchmark

lint:
	ruff check src tests scripts

security-lint:
	ruff check --select S src

typecheck:
	python3 -m mypy src scripts/run_eval.py

arch-guard:
	PYTHONPATH=src python3 -m unittest tests/test_architecture_guard.py -v

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -q

coverage:
	pytest -q --cov=wallfacer.models --cov=wallfacer.graph --cov=wallfacer.deduction --cov=wallfacer.agentcore --cov=wallfacer.sandbox --cov=wallfacer.closure --cov=wallfacer.service --cov-report=term --cov-fail-under=85

eval:
	PYTHONPATH=src python3 scripts/run_eval.py --baseline benchmarks/eval/baseline.json --fail-on-regression

phase0-fetch:
	python3 scripts/fetch_owasp_benchmark.py --cache-dir $(PHASE0_CACHE)

phase0-eval:
	@if [ -d "$(PHASE0_CACHE)" ]; then \
		PYTHONPATH=src python3 scripts/eval_phase0.py --cache-dir "$(PHASE0_CACHE)" --baseline benchmarks/phase0/baseline.json --fail-on-regression; \
	else \
		echo "[phase0] cache missing - run 'make phase0-fetch' (requires network)"; \
	fi

smoke:
	PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --verify --close --format json > /dev/null && git diff --exit-code examples/orders-benchmark/wallfacer.yaml

check: lint security-lint typecheck arch-guard test coverage eval phase0-eval smoke
