"""Opaque session tokens and their at-rest digest."""

from __future__ import annotations

import hashlib
import secrets


def new_session_token(*, nbytes: int = 32) -> str:
    """A fresh URL-safe opaque session token (never stored raw)."""
    if isinstance(nbytes, bool) or not isinstance(nbytes, int) or nbytes <= 0:
        raise ValueError("nbytes must be a positive integer")
    return secrets.token_urlsafe(nbytes)


def hash_session_token(raw_token: str) -> str:
    """The SHA-256 hex digest persisted in place of the raw session token."""
    if not isinstance(raw_token, str):
        raise TypeError("raw_token must be a string")
    return hashlib.sha256(raw_token.encode("utf-8", "surrogatepass")).hexdigest()
