"""Setup-token policy and the in-memory state machine."""

from __future__ import annotations

import string
import threading
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest

from quoin_auth.setup_token import (
    MAX_SETUP_ATTEMPTS,
    SETUP_TOKEN_BYTES,
    InMemorySetupToken,
    SetupTokenPolicy,
    hash_setup_token,
    mint_setup_token,
)

URLSAFE = set(string.ascii_letters + string.digits + "-_")


@dataclass
class State:
    token_hash: str | None = None
    attempts: int = 0
    completed_at: datetime | None = None


def test_constants() -> None:
    assert MAX_SETUP_ATTEMPTS == 10
    assert SETUP_TOKEN_BYTES == 32


def test_mint_setup_token_is_urlsafe_and_unique() -> None:
    first = mint_setup_token()
    second = mint_setup_token()
    assert first != second
    assert set(first) <= URLSAFE


def test_hash_setup_token_known_vector() -> None:
    assert hash_setup_token("abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_hash_setup_token_unicode_and_non_text() -> None:
    assert hash_setup_token("tökén") == hash_setup_token("tökén")
    assert hash_setup_token("tökén") != hash_setup_token("token")
    with pytest.raises(TypeError):
        hash_setup_token(None)  # type: ignore[arg-type]


# ----------------------------------------------------------------- policy


def test_should_mint_rotate_always_wins() -> None:
    policy = SetupTokenPolicy(max_attempts=2)
    exhausted = State(token_hash="h", attempts=2)
    assert policy.should_mint(exhausted, rotate=True) is True
    assert policy.should_mint(State(), rotate=True) is True


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        (State(), True),
        (State(attempts=9), True),
        (State(attempts=10), False),
        (State(token_hash="h"), False),
        (State(token_hash="h", attempts=10), False),
    ],
)
def test_should_mint_without_rotation(state: State, expected: bool) -> None:
    assert SetupTokenPolicy().should_mint(state, rotate=False) is expected


def test_policy_mint_stores_only_the_digest() -> None:
    policy = SetupTokenPolicy()
    state = State(attempts=7)
    token = policy.mint(state)
    assert state.token_hash == hash_setup_token(token)
    assert token not in (state.token_hash or "")
    assert state.attempts == 0


def test_policy_verify() -> None:
    policy = SetupTokenPolicy()
    state = State()
    token = policy.mint(state)
    assert policy.verify(state, token) is True
    assert policy.verify(state, "wrong") is False
    assert policy.verify(state, "tökén") is False
    assert policy.verify(state, "") is False
    assert policy.verify(state, None) is False  # type: ignore[arg-type]
    assert policy.verify(None, token) is False
    state.token_hash = None
    assert policy.verify(state, token) is False


def test_policy_record_failure_increments_then_clears_at_budget() -> None:
    policy = SetupTokenPolicy(max_attempts=2)
    state = State(token_hash="h")
    policy.record_failure(state)
    assert (state.attempts, state.token_hash) == (1, "h")
    policy.record_failure(state)
    assert (state.attempts, state.token_hash) == (2, None)


def test_policy_record_failure_above_budget_only_clears() -> None:
    policy = SetupTokenPolicy(max_attempts=2)
    state = State(token_hash="h", attempts=5)
    policy.record_failure(state)
    assert (state.attempts, state.token_hash) == (5, None)


def test_policy_complete_stamps_and_clears() -> None:
    policy = SetupTokenPolicy()
    state = State(token_hash="h", attempts=3)
    now = datetime(2026, 12, 19, tzinfo=UTC)
    policy.complete(state, now=now)
    assert state.completed_at == now
    assert state.token_hash is None
    assert state.attempts == 0


@pytest.mark.parametrize("max_attempts", [0, -1, True, 1.5])
def test_policy_rejects_bad_budget(max_attempts: object) -> None:
    with pytest.raises(ValueError):
        SetupTokenPolicy(max_attempts=max_attempts)  # type: ignore[arg-type]


# ---------------------------------------------------------------- in-memory


def test_in_memory_lazy_mint_and_single_callback() -> None:
    mints: list[str] = []
    state = InMemorySetupToken(on_mint=mints.append)
    assert mints == []
    token = state.get_or_create()
    assert token is not None
    assert mints == [token]
    assert state.get_or_create() == token
    assert mints == [token]


def test_in_memory_without_callback() -> None:
    token = InMemorySetupToken().get_or_create()
    assert token is not None


def test_in_memory_verify() -> None:
    state = InMemorySetupToken()
    token = state.get_or_create()
    assert token is not None
    assert state.verify(token) is True
    assert state.verify("wrong") is False
    assert state.verify(None) is False
    assert state.verify("tökén") is False


def test_in_memory_budget_exhaustion_latches() -> None:
    mints: list[str] = []
    state = InMemorySetupToken(max_attempts=3, on_mint=mints.append)
    token = state.get_or_create()
    assert token is not None
    assert state.verify("wrong") is False
    assert state.verify("wrong") is False
    assert state.get_or_create() == token
    assert state.verify("wrong") is False
    assert state.get_or_create() is None
    assert state.verify(token) is False
    assert state.verify("wrong") is False
    assert len(mints) == 1


def test_in_memory_success_resets_the_budget() -> None:
    state = InMemorySetupToken(max_attempts=3)
    token = state.get_or_create()
    assert token is not None
    assert state.verify("wrong") is False
    assert state.verify("wrong") is False
    assert state.verify(token) is True
    assert state.verify("wrong") is False
    assert state.verify("wrong") is False
    assert state.get_or_create() == token
    assert state.verify("wrong") is False
    assert state.get_or_create() is None


def test_in_memory_invalidate_is_irreversible() -> None:
    mints: list[str] = []
    state = InMemorySetupToken(on_mint=mints.append)
    token = state.get_or_create()
    state.invalidate()
    assert state.get_or_create() is None
    assert state.verify(token) is False
    assert len(mints) == 1


def test_in_memory_repr_hides_the_token() -> None:
    state = InMemorySetupToken()
    token = state.get_or_create()
    assert token is not None
    assert token not in repr(state)
    assert "max_attempts=10" in repr(state)


@pytest.mark.parametrize("max_attempts", [0, -1, True, 1.5])
def test_in_memory_rejects_bad_budget(max_attempts: object) -> None:
    with pytest.raises(ValueError):
        InMemorySetupToken(max_attempts=max_attempts)  # type: ignore[arg-type]


def test_in_memory_concurrent_first_use_mints_once() -> None:
    mints: list[str] = []
    state = InMemorySetupToken(on_mint=mints.append)
    results: list[str | None] = []
    barrier = threading.Barrier(16)

    def worker() -> None:
        barrier.wait()
        results.append(state.get_or_create())

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(mints) == 1
    assert set(results) == {mints[0]}


def test_in_memory_concurrent_failures_latch_exactly_once() -> None:
    mints: list[str] = []
    state = InMemorySetupToken(max_attempts=5, on_mint=mints.append)
    token = state.get_or_create()
    assert token is not None
    barrier = threading.Barrier(20)
    outcomes: list[bool] = []

    def worker(index: int) -> None:
        barrier.wait()
        outcomes.append(state.verify(f"wrong-{index}"))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert outcomes and not any(outcomes)
    assert state.get_or_create() is None
    assert state.verify(token) is False
    assert len(mints) == 1
