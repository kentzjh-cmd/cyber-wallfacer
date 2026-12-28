## Summary

<!-- Briefly describe what real failure, live-fire finding, or Milestone / Issue this PR addresses. -->

- **Trigger basis (required — no speculative hardening):**
  - [ ] Real live-fire / E2E failure log
  - [ ] Reproducible bug / regression
  - [ ] Planned milestone capability

## Type of Change

- [ ] `feat`: New feature or collector/engine capability
- [ ] `fix`: Bug fix
- [ ] `docs`: Documentation or architecture update
- [ ] `ci` / `chore`: CI/CD, tooling, or maintenance
- [ ] `refactor` / `test`: Code refactoring or test expansion

## Size & Budget (`make budget`)

- `src/wallfacer/` diff: `+X / -Y` (net: `±Z`)
- Total `src/wallfacer/` LOC: `____ / 77,085`

## Safety & Architecture Checklist (per `AGENTS.md`)

- [ ] PR title follows Conventional Commits (`feat(scope): ...`, `fix(scope): ...`, etc.)
- [ ] No plaintext credentials, `.env.local` values, or target tokens added
- [ ] No new hardcoded language/proxy regex parser added to `collectors/`
- [ ] No new round-named test file (`tests/test_round*.py`) added
- [ ] Any new LLM context passes through `agentcore.Redactor`
- [ ] Any gate verdict or closure claim attaches verifiable `Evidence`
- [ ] `src/wallfacer/models/` and `__init__.py` contracts remain pure stdlib
- [ ] `make hygiene && make budget && make arch-guard` and local tests pass (`PYTHONPATH=src python3 -m unittest discover -s tests -v`)
