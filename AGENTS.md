# AGENTS.md

## Purpose

Quoin is the ecosystem's shared, framework-free auth primitives library
(distribution `quoin-auth`, import package `quoin_auth`). Five host apps
consume it as an exact-pinned dependency once a release is published; this
repo stays standalone and never imports a host.

## Repository layout

- `src/quoin_auth/` -- the typed import package (`py.typed`):
  `compare`, `csrf`, `cookies`, `sessions`, `setup_token`.
- `tests/` -- pytest suite, including ported CSRF conformance vectors,
  boundary/tamper cases and setup-token concurrency tests.
- `pyproject.toml` -- project metadata, uv build backend, ruff/mypy/pytest
  and coverage configuration. `uv.lock` is committed and generated.
- `.github/workflows/ci.yml` -- reusable CI (also called by the publish gate).
- `.github/workflows/publish.yml` -- tag-gated Trusted Publishing to PyPI.

## Commands

- Lock (offline when needed): `uv lock` / `uv lock --offline`
- Install locked: `uv sync --frozen`
- Tests with branch coverage (floor 95%): `uv run pytest`
- Lint: `uv run ruff check .`
- Format check: `uv run ruff format --check .` (write: `uv run ruff format .`)
- Type check (strict): `uv run mypy`
- Build: `uv build` (inspect `dist/` for forbidden files)
- Everything before a commit: `uv lock --check`, `uv sync --frozen`,
  `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy`,
  `uv run pytest`, `uv build`

## Conventions

- `requires-python >= 3.14`; zero runtime dependencies -- standard library
  only (`hashlib`, `hmac`, `secrets`, `threading`, `time`, `datetime`,
  `typing`). Never import FastAPI, Starlette, SQLAlchemy, Pydantic or any host.
- No default secret, no module-level token state, no logging. Secrets and
  setup tokens must never appear in a repr, exception message or log line;
  `InMemorySetupToken.on_mint` exists so the host owns the one log line.
- `CsrfCodec.validate` and `constant_time_equals` never raise on hostile
  input; validation checks the MAC before the expiry. MAC material is
  length-prefixed. Keep `quoin-csrf-v1` changes versioned, not silent.
- Tests are behavioral and meaningful: every new branch gets a test, not just
  a coverage hit. Concurrency tests use real threads.
- `uv.lock` is generated: change dependency ranges in `pyproject.toml`, then
  re-lock; never hand-edit it. `.env` files and secrets are never committed.
- Cross-app behavior follows the ecosystem hub's `docs/principles.md`
  (ADR 0011): standalone first, integrate only at the edge over a public
  contract, and record the edge in the hub's `repos.yaml`.
- Distribution follows ADR 0012: public PyPI via Trusted Publishing only,
  tag `quoin-auth-v<version>` gated on `pyproject.toml`, protected
  `pypi-quoin-auth` environment, no long-lived tokens.
