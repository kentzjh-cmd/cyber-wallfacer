.PHONY: lint security-lint typecheck arch-guard test coverage eval smoke check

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

smoke:
	PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --verify --close --format json > /dev/null && git diff --exit-code examples/orders-benchmark/wallfacer.yaml

check: lint security-lint typecheck arch-guard test coverage eval smoke
