# Contributing to Cyber Wallfacer

We welcome contributions aligned with Cyber Wallfacer's blue-team-first architecture and safety rules in [AGENTS.md](./AGENTS.md).

---

## 1. Branching & Pull Request Workflow

Keep `main` always green and deployable:
- Create a dedicated branch from `main` for any non-trivial change:
  - `feat/<scope>` — new collector, deduction rule, sandbox adapter, or UX capability
  - `fix/<scope>` — bug fix or Cypher/parser correction
  - `refactor/<scope>` — internal cleanup without behavior regression
  - `docs/<scope>` — PRD, architecture, or guide updates
  - `ci/<scope>` — GitHub Actions, linting, or packaging changes
- Open a Pull Request targeting `main` and fill out [.github/PULL_REQUEST_TEMPLATE.md](./.github/PULL_REQUEST_TEMPLATE.md).
- Every PR must pass all GitHub Actions checks (`CI` and `Security`).

---

## 2. Commit & Release Conventions

- Follow **Conventional Commits**:
  - `feat(collectors): add AWS read-only IAM collector`
  - `fix(graph): use Neo4j 5 Community single-property uniqueness constraint`
  - `docs(prd): clarify P1 early pruning criteria`
  - `ci: add Neo4j 5 service integration job`
- Releases follow **Semantic Versioning (`vX.Y.Z`)** documented in [CHANGELOG.md](./CHANGELOG.md). Pushing a `v*.*.*` tag triggers `.github/workflows/release.yml` to build and attach distribution artifacts.

---

## 3. Local Development & Testing

Zero third-party dependencies are required to run the full unit, tabletop, and benchmark suite locally:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --verify --close --format markdown
```

If optional dev tools (`ruff`, `mypy`, `pytest`, `neo4j`) are installed:

```bash
pip install -e ".[dev,yaml]"
ruff check src tests
mypy src
pytest -v
```

When Docker is unavailable locally, GitHub Actions (`ci.yml`) automatically runs the live `neo4j:5-community` integration test suite (`tests/test_neo4j_integration.py`) on every push and pull request.
