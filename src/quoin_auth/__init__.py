"""Quoin: framework-free auth primitives shared across the ecosystem apps."""

from __future__ import annotations

from quoin_auth.compare import constant_time_equals
from quoin_auth.cookies import SameSite, clear_cookie_args, cookie_args, cookie_secure_for
from quoin_auth.csrf import (
    DEFAULT_MAX_TOKEN_LEN,
    DEFAULT_NONCE_BYTES,
    DEFAULT_TOKEN_VERSION,
    Binding,
    CsrfCodec,
    session_binding,
)
from quoin_auth.sessions import hash_session_token, new_session_token
from quoin_auth.setup_token import (
    MAX_SETUP_ATTEMPTS,
    SETUP_TOKEN_BYTES,
    InMemorySetupToken,
    SetupTokenPolicy,
    SetupTokenState,
    hash_setup_token,
    mint_setup_token,
)

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_MAX_TOKEN_LEN",
    "DEFAULT_NONCE_BYTES",
    "DEFAULT_TOKEN_VERSION",
    "MAX_SETUP_ATTEMPTS",
    "SETUP_TOKEN_BYTES",
    "Binding",
    "CsrfCodec",
    "InMemorySetupToken",
    "SameSite",
    "SetupTokenPolicy",
    "SetupTokenState",
    "__version__",
    "clear_cookie_args",
    "constant_time_equals",
    "cookie_args",
    "cookie_secure_for",
    "hash_session_token",
    "hash_setup_token",
    "mint_setup_token",
    "new_session_token",
    "session_binding",
]
