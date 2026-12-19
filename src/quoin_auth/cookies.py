"""Cookie attribute dictionaries for auth cookies; no web framework types.

Hosts keep their cookie names, lifetimes and Secure policy inputs; this
module only builds the keyword arguments they pass to
``Response.set_cookie(name, value, **args)``.
"""

from __future__ import annotations

from typing import Literal

SameSite = Literal["lax", "strict", "none"]

_SAMESITE_VALUES = frozenset({"lax", "strict", "none"})


def cookie_secure_for(*, configured: bool, scheme: str) -> bool:
    """The Secure flag: always when configured, else only for https requests."""
    return bool(configured) or (isinstance(scheme, str) and scheme.strip().lower() == "https")


def cookie_args(
    *,
    max_age: int,
    httponly: bool,
    secure: bool,
    samesite: SameSite = "lax",
    path: str = "/",
) -> dict[str, object]:
    """Keyword arguments for setting an auth cookie.

    The result is a plain dict: ``path``, ``max_age``, ``httponly``,
    ``secure`` and ``samesite``. Hosts decide HttpOnly, SameSite and the
    Secure flag; this helper only validates and normalises them.
    """
    if isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0:
        raise ValueError("max_age must be a non-negative integer")
    if samesite not in _SAMESITE_VALUES:
        raise ValueError("samesite must be 'lax', 'strict' or 'none'")
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("path must be an absolute cookie path")
    return {
        "path": path,
        "max_age": max_age,
        "httponly": bool(httponly),
        "secure": bool(secure),
        "samesite": samesite,
    }


def clear_cookie_args(
    *,
    httponly: bool,
    secure: bool,
    samesite: SameSite = "lax",
    path: str = "/",
) -> dict[str, object]:
    """Arguments for clearing an auth cookie: the same attributes, ``max_age=0``."""
    return cookie_args(max_age=0, httponly=httponly, secure=secure, samesite=samesite, path=path)
