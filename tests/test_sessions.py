"""Opaque session tokens and their at-rest digest."""

import string

import pytest

from quoin_auth.sessions import hash_session_token, new_session_token

URLSAFE = set(string.ascii_letters + string.digits + "-_")


def test_new_session_token_is_urlsafe_and_unique() -> None:
    first = new_session_token()
    second = new_session_token()
    assert first != second
    assert first
    assert set(first) <= URLSAFE


def test_new_session_token_honours_nbytes() -> None:
    assert len(new_session_token(nbytes=1)) >= 2
    assert len(new_session_token(nbytes=64)) > len(new_session_token(nbytes=16))


@pytest.mark.parametrize("nbytes", [0, -1, True, 1.5, "32"])
def test_new_session_token_rejects_bad_entropy(nbytes: object) -> None:
    with pytest.raises(ValueError):
        new_session_token(nbytes=nbytes)  # type: ignore[arg-type]


def test_hash_session_token_known_vector() -> None:
    assert hash_session_token("abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_hash_session_token_unicode() -> None:
    assert hash_session_token("tökén") == hash_session_token("tökén")
    assert hash_session_token("tökén") != hash_session_token("token")
    assert len(hash_session_token("tökén")) == 64


@pytest.mark.parametrize("value", [None, b"abc", 1])
def test_hash_session_token_requires_text(value: object) -> None:
    with pytest.raises(TypeError):
        hash_session_token(value)  # type: ignore[arg-type]
