# Contributing to Cyber Wallfacer

We welcome contributions aligned with Cyber Wallfacer's blue-team-first architecture and safety rules in [AGENTS.md](./AGENTS.md). Participation is governed by the [Code of Conduct](./CODE_OF_CONDUCT.md), including its dual-use and research-specific responsibilities.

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

---

## 4. Documentation Language

**English is the primary language of this repository's documentation**, and every
canonical document has a **Chinese counterpart under [docs/zh/](./docs/zh/)** that is
maintained **in parallel**. Both invariants are enforced mechanically by
[tests/test_documentation_language.py](./tests/test_documentation_language.py), which
fails CI if:

- a canonical document contains untranslated CJK text;
- a canonical document is missing its Chinese mirror (or the mirror set contains a
  file with no English counterpart);
- a Chinese mirror contains no Chinese text (i.e. it was emptied or replaced by a
  copy of the English);
- a relative Markdown link does not resolve, in either language.

When you change an English document, update its Chinese mirror **in the same PR**. The
English document is authoritative; if the two versions disagree, the English version
is the defect and the Chinese translation is what needs fixing.

Translation rules:

- Translate prose only. Never translate code blocks, inline code spans, file paths,
  identifiers, enum values, numbers or link targets.
- Preserve the structure 1:1 with the source: heading count and order, table row and
  column counts, code fence count, and list item count.
- Keep every measured number, commit SHA, issue/PR number and CVE/CWE identifier
  byte-identical.
- Keep status markers (Done, Planned, Next, Frozen) exactly as they are.
- Rewrite relative links so they resolve from the deeper `docs/zh/` location (for
  example `../src/...` becomes `../../src/...`).

See [AGENTS.md](./AGENTS.md) section 3.1 for the full documentation set and its
Chinese counterparts.
