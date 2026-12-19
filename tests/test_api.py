"""Public import surface and framework-free import graph."""

from __future__ import annotations

import importlib
import subprocess
import sys
import tomllib
from pathlib import Path

import quoin_auth

SUBMODULES = ("compare", "cookies", "csrf", "sessions", "setup_token")


def test_version_matches_pyproject() -> None:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    assert quoin_auth.__version__ == data["project"]["version"]


def test_all_declared_names_resolve() -> None:
    for name in quoin_auth.__all__:
        assert hasattr(quoin_auth, name), name


def test_submodules_import() -> None:
    for name in SUBMODULES:
        assert importlib.import_module(f"quoin_auth.{name}") is not None


def test_star_import_exposes_the_public_surface() -> None:
    namespace: dict[str, object] = {}
    exec("from quoin_auth import *", namespace)  # noqa: S102 - fixed literal
    assert "CsrfCodec" in namespace
    assert "SetupTokenPolicy" in namespace


def test_import_pulls_in_no_web_framework() -> None:
    code = (
        "import sys, quoin_auth\n"
        "banned = {'fastapi', 'starlette', 'sqlalchemy', 'pydantic'}\n"
        "loaded = banned & set(sys.modules)\n"
        "assert not loaded, loaded\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)
