## Summary

<!-- Briefly describe what this PR changes and which Milestone / Issue it addresses. -->

## Type of Change

- [ ] `feat`: New feature or collector/engine capability
- [ ] `fix`: Bug fix
- [ ] `docs`: Documentation or architecture update
- [ ] `ci` / `chore`: CI/CD, tooling, or maintenance
- [ ] `refactor` / `test`: Code refactoring or test expansion

## Safety & Architecture Checklist (per `AGENTS.md`)

- [ ] No plaintext credentials, `.env.local` values, or target tokens added
- [ ] Any new LLM context passes through `agentcore.Redactor`
- [ ] Any gate verdict or closure claim attaches verifiable `Evidence`
- [ ] `src/wallfacer/models.py` and `__init__.py` contracts remain pure stdlib
- [ ] Local tests pass (`PYTHONPATH=src python3 -m unittest discover -s tests -v`)
