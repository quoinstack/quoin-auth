"""First-run setup-token policy and an in-memory state machine.

Nothing here logs a token: :class:`InMemorySetupToken` calls ``on_mint``
exactly once per mint so the host owns the single ``setup_token=`` log
line, and the value never appears in a repr or exception.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
from collections.abc import Callable
from datetime import datetime
from typing import Protocol

from quoin_auth.compare import constant_time_equals

MAX_SETUP_ATTEMPTS = 10
SETUP_TOKEN_BYTES = 32


class SetupTokenState(Protocol):
    """Mutable fields the policy needs from a persisted setup-state row."""

    token_hash: str | None
    attempts: int
    completed_at: datetime | None


def mint_setup_token() -> str:
    """A fresh high-entropy URL-safe setup token."""
    return secrets.token_urlsafe(SETUP_TOKEN_BYTES)


def hash_setup_token(token: str) -> str:
    """The SHA-256 hex digest stored for a setup token."""
    if not isinstance(token, str):
        raise TypeError("token must be a string")
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


class SetupTokenPolicy:
    """The setup-token state machine, parameterised by its attempt budget."""

    def __init__(self, max_attempts: int = MAX_SETUP_ATTEMPTS) -> None:
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts <= 0:
            raise ValueError("max_attempts must be a positive integer")
        self.max_attempts = max_attempts

    def should_mint(self, state: SetupTokenState, *, rotate: bool) -> bool:
        """Whether a new token should be minted for this state.

        ``rotate`` (startup) always mints, even past an exhausted budget.
        Otherwise a token is minted only when none is usable: the hash is
        cleared and the budget is not yet exhausted.
        """
        if rotate:
            return True
        return state.token_hash is None and state.attempts < self.max_attempts

    def mint(self, state: SetupTokenState) -> str:
        """Mint a token, store only its digest and reset the attempt count."""
        token = mint_setup_token()
        state.token_hash = hash_setup_token(token)
        state.attempts = 0
        return token

    def verify(self, state: SetupTokenState | None, presented: str) -> bool:
        """Constant-time check of a presented token against the stored hash."""
        if state is None or state.token_hash is None:
            return False
        if not isinstance(presented, str) or not presented:
            return False
        return constant_time_equals(hash_setup_token(presented), state.token_hash)

    def record_failure(self, state: SetupTokenState) -> None:
        """Record one failed presentation against the global budget.

        At or above the budget the hash is cleared and the count is left
        untouched; otherwise the count increments and reaching the budget
        clears the hash.
        """
        if state.attempts >= self.max_attempts:
            state.token_hash = None
            return
        state.attempts += 1
        if state.attempts >= self.max_attempts:
            state.token_hash = None

    def complete(self, state: SetupTokenState, *, now: datetime) -> None:
        """Close the setup path: stamp completion and clear the token state."""
        state.completed_at = now
        state.token_hash = None
        state.attempts = 0


class InMemorySetupToken:
    """Per-process setup token: lazy mint, attempt budget, latch, callback.

    One lock guards the token, the invalidation latch and the attempt count.
    The budget is keyed on the current token fingerprint. Once invalidated
    (budget exhausted or :meth:`invalidate`), the getter returns ``None``
    for the rest of the process instead of re-minting. ``on_mint`` runs
    under the lock exactly once per mint and must not call back into this
    object.
    """

    def __init__(
        self,
        *,
        max_attempts: int = MAX_SETUP_ATTEMPTS,
        on_mint: Callable[[str], None] | None = None,
    ) -> None:
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts <= 0:
            raise ValueError("max_attempts must be a positive integer")
        self._max_attempts = max_attempts
        self._on_mint = on_mint
        self._lock = threading.Lock()
        self._token: str | None = None
        self._invalidated = False
        self._attempts = 0
        self._attempt_fingerprint: str | None = None

    def __repr__(self) -> str:
        return f"{type(self).__name__}(max_attempts={self._max_attempts})"

    def get_or_create(self) -> str | None:
        """The active token, minting once on first need; ``None`` once latched."""
        with self._lock:
            return self._get_or_create_locked()

    def verify(self, presented: str | None) -> bool:
        """Check a candidate token and maintain the failed-attempt budget."""
        with self._lock:
            stored = self._get_or_create_locked()
            if stored is None:
                return False
            fingerprint = hash_setup_token(stored)
            if fingerprint != self._attempt_fingerprint:
                # A new token restarts the budget against its own failures.
                self._attempts = 0
                self._attempt_fingerprint = fingerprint
            if isinstance(presented, str) and presented and constant_time_equals(presented, stored):
                self._attempts = 0
                return True
            self._attempts += 1
            if self._attempts >= self._max_attempts:
                self._invalidate_locked()
            return False

    def invalidate(self) -> None:
        """Burn the token irreversibly for this process."""
        with self._lock:
            self._invalidate_locked()

    def _get_or_create_locked(self) -> str | None:
        if self._invalidated:
            return None
        if self._token is None:
            token = mint_setup_token()
            self._token = token
            self._attempts = 0
            if self._on_mint is not None:
                self._on_mint(token)
        return self._token

    def _invalidate_locked(self) -> None:
        self._token = None
        self._invalidated = True
        self._attempts = 0
        self._attempt_fingerprint = None
