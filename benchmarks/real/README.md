# Offline Real-Product Precision Baseline (N1-5)

This directory holds the offline real-product precision baseline that runs in CI
on every pull request **without Docker and without an LLM**. It exercises the
deterministic core (`wallfacer.graph.SecurityGraph`) over five-layer snapshot
fixtures and reports per-layer recall / precision plus noise reduction, so a
real-product regression can never hide behind the synthetic 20/20 eval suite.

## Fixtures

[`fixtures.json`](fixtures.json) lists the fixtures:

| Fixture | Product | Non-code? | Workspace |
| --- | --- | --- | --- |
| `java-lab-offline` | RuoYi-Vue (Spring Boot) | no | [`examples/java-lab`](../../examples/java-lab) |
| `juice-shop-offline` | OWASP Juice Shop | no | [`examples/juice-shop-lab`](../../examples/juice-shop-lab) |
| `dolibarr-benchmark-offline` | Dolibarr 24.0.4 (sanitized 3-node benchmark) | no | [`examples/dolibarr-benchmark`](../../examples/dolibarr-benchmark) |
| `k8s-iam-ci-non-code` | K8s RBAC/NetworkPolicy + AWS IAM + CI runner | **yes** | [`examples/k8s-iam-ci-lab`](../../examples/k8s-iam-ci-lab) |

Each fixture lists `expected_findings` — anchors that must appear in the
deduced chain output. A missing expected finding fails the run.

The **non-code** fixture satisfies PRD §7.2 criterion 1: the zero-Docker
baseline is verifiable outside code repositories (Terraform/K8s/IAM snapshots).

## Reproducible command

```bash
PYTHONPATH=src python3 scripts/run_real_product_baseline.py \
    --fixtures benchmarks/real/fixtures.json --json
```

The runner exits non-zero when any annotated expected finding is not matched.

## What the metrics reflect

* **N1-2 three-state gates** — only `effective`/`verified` gates can resolve a
  chain to `mitigated`.
* **N1-3 `no_route` exclusion** — chains with no known entry route are excluded
  from the exploitable set and from noise-reduction denominators.

## Live lab harness

The heavyweight Docker/Neo4j lab harness (`examples/*-lab/scripts/`) stays
optional; it is not required to run this baseline.
