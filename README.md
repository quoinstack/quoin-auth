# quoin-auth

Framework-free auth primitives shared by the ecosystem's Python applications:
constant-time text comparison, signed double-submit CSRF tokens, cookie
attribute dictionaries, opaque session tokens and their at-rest digest, and
first-run setup-token policy. It is a plain standard-library library: no web
framework, database, logging configuration or secret storage is imported, and
hosts keep their cookie names, flags, TTLs, secrets, persistence and HTTP glue.

## Status

Published to PyPI: `quoin-auth` 0.1.0
(<https://pypi.org/project/quoin-auth/0.1.0/>). Install it with
`pip install quoin-auth` (or `uv add quoin-auth`). Releases are cut from the
`quoin-auth-v<version>` tag and published by Trusted Publishing from the
protected `pypi-quoin-auth` environment.

## Links

- Source, issues and releases: <https://github.com/quoinstack/quoin-auth>
- Changelog: [CHANGELOG.md](CHANGELOG.md)

## Quick start

```powershell
uv sync --frozen
uv run pytest
```

Build and install the wheel locally:

```powershell
uv build
uv pip install dist/quoin_auth-0.1.0-py3-none-any.whl
```

## Layout

- `src/quoin_auth/` -- the import package (typed, `py.typed`).
  - `compare.py` -- `constant_time_equals`.
  - `csrf.py` -- `CsrfCodec`, `session_binding`, `DEFAULT_MAX_TOKEN_LEN`.
  - `cookies.py` -- `cookie_secure_for`, `cookie_args`, `clear_cookie_args`.
  - `sessions.py` -- `new_session_token`, `hash_session_token`.
  - `setup_token.py` -- `SetupTokenPolicy`, `InMemorySetupToken`, constants.
- `tests/` -- unit, conformance-vector, boundary and concurrency tests.
- `.github/workflows/` -- CI and the tag-gated Trusted Publishing workflow.

## Configuration

None. There are no environment variables, no default secret and no global
state: callers pass secrets and policy values explicitly, and nothing is
logged by this package. A setup token is surfaced only through the host's
`on_mint` callback, so the host owns the single log line.

## Ecosystem integration

Optional and additive. Sibling apps consume a published release as an exact
pin (ADR 0012); nothing in this package imports a sibling repository or
requires one. Integration is per-app adoption of the public API only.

## Verification

The checks CI runs (see `AGENTS.md` for the authoritative commands):
`uv lock --check`, `uv sync --frozen`, `ruff check`, `ruff format --check`,
`mypy` (strict), `pytest` with branch coverage at or above 95%, and
`uv build` plus a wheel/sdist content inspection.

## License

MIT -- see `LICENSE`.
