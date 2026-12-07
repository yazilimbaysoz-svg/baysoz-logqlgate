# Plan — baysoz-logqlgate

**Baysöz Labs** <baysozlabs@proton.me>

## Objective
Ship a production-grade, offline LogQL static conformance/cost-risk oracle with deterministic CLI outputs and SARIF CI gating.

## Delivered in v0.1.0
- [x] Market research and architecture docs
- [x] Python 3.13+ stdlib-only package (`baysoz_logqlgate`)
- [x] LogQL parser/model for common production query shapes
- [x] 20 deterministic rules (`LGQ001`-`LGQ020`)
- [x] CLI: `check`, `parse`, `rules`
- [x] Output formats: text, JSON, SARIF 2.1.0
- [x] Tests for parser, rules, CLI
- [x] CI workflow, README, security policy, changelog, MIT license
- [x] Quality gates: pytest, ruff, semgrep

## Quality gates
```bash
uv venv && uv pip install -e . && uv pip install pytest ruff && \
uv run pytest -q && uv run ruff check --select E,F,W,S,B . && uvx semgrep --config p/default --error .
```

## Release checklist
- [x] Baysöz Labs attribution in package metadata, license, docs, CLI version/help
- [x] No secrets, no network calls, no runtime deps
- [x] Live CLI smoke tests against adversarial inputs
- [x] GitHub repo created and pushed
- [x] Factory result JSON written
