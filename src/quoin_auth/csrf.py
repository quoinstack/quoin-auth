"""Signed double-submit CSRF tokens: ``nonce.expiry.mac``.

The MAC covers the token version, the caller's binding, the nonce and the
expiry as length-prefixed fields, so field boundaries cannot collide. The
codec is framework-free: hosts own cookie names, flags, TTLs, secrets and
session storage, and pass a binding (usually :func:`session_binding`).
Validation never raises on hostile input; it checks the MAC before the
embedded expiry.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections.abc import Callable

from quoin_auth.compare import constant_time_equals

DEFAULT_MAX_TOKEN_LEN = 256
DEFAULT_TOKEN_VERSION = "quoin-csrf-v1"
DEFAULT_NONCE_BYTES = 16

Binding = Callable[[str | None], str]


def session_binding(raw_session_token: str | None) -> str:
    """Bind a CSRF token to a raw session cookie: ``session:<sha256>``.

    A missing, empty or non-text session cookie binds as ``anonymous``.
    """
    if not isinstance(raw_session_token, str) or not raw_session_token:
        return "anonymous"
    digest = hashlib.sha256(raw_session_token.encode("utf-8", "surrogatepass")).hexdigest()
    return f"session:{digest}"


def _field(value: str) -> str:
    """Length-prefix one MAC field so field boundaries cannot collide."""
    return f"{len(value)}:{value}"


class CsrfCodec:
    """Mint and validate signed CSRF tokens for one secret and version.

    The secret is never part of the representation. Key custody, rotation
    and cookie transport stay in the host application.
    """

    def __init__(
        self,
        secret: bytes,
        *,
        token_version: str = DEFAULT_TOKEN_VERSION,
        max_token_len: int = DEFAULT_MAX_TOKEN_LEN,
        nonce_bytes: int = DEFAULT_NONCE_BYTES,
    ) -> None:
        if not isinstance(secret, (bytes, bytearray, memoryview)) or not secret:
            raise ValueError("secret must be non-empty bytes")
        if not isinstance(token_version, str) or not token_version:
            raise ValueError("token_version must be a non-empty string")
        if (
            isinstance(max_token_len, bool)
            or not isinstance(max_token_len, int)
            or max_token_len <= 0
        ):
            raise ValueError("max_token_len must be a positive integer")
        if isinstance(nonce_bytes, bool) or not isinstance(nonce_bytes, int) or nonce_bytes <= 0:
            raise ValueError("nonce_bytes must be a positive integer")
        self._secret = bytes(secret)
        self._token_version = token_version
        self._max_token_len = max_token_len
        self._nonce_bytes = nonce_bytes

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(token_version={self._token_version!r}, "
            f"max_token_len={self._max_token_len}, nonce_bytes={self._nonce_bytes})"
        )

    @property
    def token_version(self) -> str:
        """The domain-separation label mixed into every MAC."""
        return self._token_version

    @property
    def max_token_len(self) -> int:
        """The longest token accepted (and mintable)."""
        return self._max_token_len

    @property
    def nonce_bytes(self) -> int:
        """Entropy bytes used for a default nonce."""
        return self._nonce_bytes

    def _mac(self, binding: str, nonce: str, expiry: int) -> str:
        material = "|".join(
            [
                _field(self._token_version),
                _field(binding),
                _field(nonce),
                _field(str(expiry)),
            ]
        ).encode("utf-8", "surrogatepass")
        return hmac.new(self._secret, material, hashlib.sha256).hexdigest()

    def mint(
        self,
        binding: str,
        *,
        ttl_seconds: int,
        now: int | None = None,
        nonce: str | None = None,
    ) -> str:
        """Mint a token for *binding* carrying its own expiry.

        Raises :class:`ValueError` for an invalid binding, a non-positive
        TTL, a non-integer clock, a malformed nonce, or a token longer than
        the configured limit.
        """
        if not isinstance(binding, str):
            raise ValueError("binding must be a string")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a positive integer")
        issued = int(time.time()) if now is None else now
        if isinstance(issued, bool) or not isinstance(issued, int):
            raise ValueError("now must be an integer epoch second")
        expiry = issued + ttl_seconds
        if nonce is None:
            nonce = secrets.token_urlsafe(self._nonce_bytes)
        elif not isinstance(nonce, str) or not nonce or not nonce.isascii() or "." in nonce:
            raise ValueError("nonce must be non-empty ASCII without '.'")
        token = f"{nonce}.{expiry}.{self._mac(binding, nonce, expiry)}"
        if len(token) > self._max_token_len:
            raise ValueError("minted token exceeds max_token_len")
        return token

    def validate(self, binding: str, token: str | None, *, now: int | None = None) -> bool:
        """Whether *token* is well-formed, MAC-valid for *binding* and unexpired.

        The expiry second itself is still valid (``expiry >= now``). The
        MAC is checked before the expiry, and no input makes this raise.
        """
        if not isinstance(binding, str):
            return False
        if not isinstance(token, str) or not token:
            return False
        if len(token) > self._max_token_len or not token.isascii():
            return False
        parts = token.split(".")
        if len(parts) != 3:
            return False
        nonce, raw_expiry, mac = parts
        if not nonce or not raw_expiry or not mac:
            return False
        try:
            expiry = int(raw_expiry)
        except ValueError:
            return False
        # Canonical decimal only: rejects "05", "+5", " 5", "1_0" and any
        # other spelling that would alias the MACed expiry.
        if str(expiry) != raw_expiry:
            return False
        expected = self._mac(binding, nonce, expiry)
        if not hmac.compare_digest(mac, expected):
            return False
        try:
            current = int(time.time()) if now is None else int(now)
        except TypeError, ValueError, OverflowError:
            return False
        return expiry >= current

    def valid_values(
        self,
        *,
        session_token: str | None,
        csrf_cookie: str | None,
        csrf_header: str | None,
        binding: Binding = session_binding,
    ) -> bool:
        """Double-submit check: cookie equals header and is valid for the session."""
        if not csrf_cookie or not csrf_header:
            return False
        if not constant_time_equals(csrf_cookie, csrf_header):
            return False
        try:
            bound = binding(session_token)
        except Exception:  # A hostile request must never turn into a 500.
            return False
        if not isinstance(bound, str):
            return False
        return self.validate(bound, csrf_cookie)
