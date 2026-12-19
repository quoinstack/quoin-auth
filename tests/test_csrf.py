"""CsrfCodec: conformance vectors, tamper, expiry, unicode and length guards."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable

import pytest

from quoin_auth.csrf import (
    DEFAULT_MAX_TOKEN_LEN,
    DEFAULT_NONCE_BYTES,
    DEFAULT_TOKEN_VERSION,
    CsrfCodec,
    session_binding,
)

SECRET = b"conformance-secret"
ROTATED = b"rotated-secret"


def test_constants_are_canonical() -> None:
    assert DEFAULT_MAX_TOKEN_LEN == 256
    assert DEFAULT_TOKEN_VERSION == "quoin-csrf-v1"
    assert DEFAULT_NONCE_BYTES == 16


def test_session_binding_known_vector() -> None:
    assert session_binding("abc") == (
        "session:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


@pytest.mark.parametrize("value", [None, "", 123, b"abc"])
def test_session_binding_anonymous_without_text(value: object) -> None:
    assert session_binding(value) == "anonymous"  # type: ignore[arg-type]


def test_session_binding_matches_independent_sha256() -> None:
    raw = "rät-session-token"
    expected = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    assert session_binding(raw) == f"session:{expected}"


# ---------------------------------------------------------------- vectors


def _tamper_expiry(token: str) -> str:
    nonce, expiry, mac = token.split(".")
    return f"{nonce}.{int(expiry) + 1}.{mac}"


def _tamper_nonce(token: str) -> str:
    _, expiry, mac = token.split(".")
    return f"other-nonce.{expiry}.{mac}"


def _tamper_mac(token: str) -> str:
    nonce, expiry, mac = token.split(".")
    flipped = mac[:-1] + ("0" if mac[-1] != "0" else "1")
    return f"{nonce}.{expiry}.{flipped}"


VECTORS: list[tuple[str, str, int, Callable[[str], str] | None, str, int, bool]] = [
    ("valid-roundtrip", "session:a", 60, None, "session:a", 1030, True),
    ("valid-at-expiry-second", "session:a", 60, None, "session:a", 1060, True),
    ("expired-one-second-later", "session:a", 60, None, "session:a", 1061, False),
    ("cross-binding-rejected", "session:a", 60, None, "session:b", 1030, False),
    ("anonymous-not-session", "anonymous", 60, None, "session:a", 1030, False),
    ("tampered-expiry-rejected", "session:a", 60, _tamper_expiry, "session:a", 1030, False),
    ("tampered-nonce-rejected", "session:a", 60, _tamper_nonce, "session:a", 1030, False),
    ("tampered-mac-rejected", "session:a", 60, _tamper_mac, "session:a", 1030, False),
]


@pytest.mark.parametrize(
    ("case_id", "binding", "ttl", "mutate", "check_binding", "now", "expected"),
    VECTORS,
    ids=[case[0] for case in VECTORS],
)
def test_signed_token_conformance_vectors(
    case_id: str,
    binding: str,
    ttl: int,
    mutate: Callable[[str], str] | None,
    check_binding: str,
    now: int,
    expected: bool,
) -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint(binding, ttl_seconds=ttl, now=1000, nonce="conformance-nonce")
    if mutate is not None:
        token = mutate(token)
    assert codec.validate(check_binding, token, now=now) is expected, case_id


def test_rotated_secret_rejects_old_token() -> None:
    token = CsrfCodec(SECRET).mint("session:a", ttl_seconds=60, now=1000)
    assert CsrfCodec(ROTATED).validate("session:a", token, now=1030) is False


def test_token_version_separates_domains() -> None:
    old = CsrfCodec(SECRET, token_version="quoin-csrf-v0")
    current = CsrfCodec(SECRET)
    token = old.mint("session:a", ttl_seconds=60, now=1000)
    assert current.validate("session:a", token, now=1030) is False
    assert old.validate("session:a", token, now=1030) is True


def test_oversized_valid_shape_fails_on_length_guard() -> None:
    wide = CsrfCodec(SECRET, max_token_len=10_000)
    token = wide.mint("session:a", ttl_seconds=60, now=1000, nonce="a" * 250)
    assert len(token) > DEFAULT_MAX_TOKEN_LEN
    assert wide.validate("session:a", token, now=1030) is True
    assert CsrfCodec(SECRET).validate("session:a", token, now=1030) is False


def test_non_ascii_token_fails_on_ascii_guard_without_raising() -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint("b", ttl_seconds=60, now=1000, nonce="nonce")
    nonce, expiry, mac = token.split(".")
    assert codec.validate("b", f"nönce.{expiry}.{mac}", now=1030) is False
    assert codec.validate("b", f"{nonce}.{expiry}.{mac}ö", now=1030) is False


def test_unicode_binding_roundtrips() -> None:
    codec = CsrfCodec(SECRET)
    binding = "sëssion:秘密-🔐"
    token = codec.mint(binding, ttl_seconds=60, now=1000)
    assert codec.validate(binding, token, now=1030) is True
    assert codec.validate(binding + "x", token, now=1030) is False


def test_length_prefix_prevents_field_boundary_collision() -> None:
    codec = CsrfCodec(SECRET)
    first = codec.mint("a|b", ttl_seconds=60, now=1000, nonce="c")
    second = codec.mint("a", ttl_seconds=60, now=1000, nonce="b|c")
    assert first.split(".")[2] != second.split(".")[2]


def test_mac_is_checked_before_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint("b", ttl_seconds=60, now=1000, nonce="n")
    nonce, expiry, _ = token.split(".")
    tampered = f"{nonce}.{expiry}.{'0' * 64}"
    calls: list[tuple[object, object]] = []
    real = hmac.compare_digest

    def spy(left: object, right: object) -> bool:
        calls.append((left, right))
        return real(left, right)  # type: ignore[arg-type]

    monkeypatch.setattr("quoin_auth.csrf.hmac.compare_digest", spy)
    assert codec.validate("b", tampered, now=10_000) is False
    assert len(calls) == 1


@pytest.mark.parametrize(
    "token",
    [
        None,
        "",
        "no-dots",
        "a.b",
        "a.b.c.d",
        ".1060.mac",
        "nonce..mac",
        "nonce.1060.",
        "nonce.notanint.mac",
        "nonce.1060." + "0" * 64,
        "a" * 300,
    ],
)
def test_malformed_tokens_are_rejected(token: str | None) -> None:
    assert CsrfCodec(SECRET).validate("b", token, now=1030) is False


def test_non_canonical_expiry_spellings_are_rejected() -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint("b", ttl_seconds=60, now=1000, nonce="n")
    nonce, expiry, mac = token.split(".")
    for raw in ("0" + expiry, "+" + expiry, " " + expiry, expiry + " ", "1_060"):
        assert codec.validate("b", f"{nonce}.{raw}.{mac}", now=1030) is False, raw


def test_negative_expiry_is_canonical_and_validates() -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint("b", ttl_seconds=60, now=-100)
    assert token.split(".")[1] == "-40"
    assert codec.validate("b", token, now=-50) is True
    assert codec.validate("b", token, now=-39) is False


def test_validate_never_raises_on_hostile_now() -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint("b", ttl_seconds=60, now=1000)
    assert codec.validate("b", token, now="nope") is False  # type: ignore[arg-type]
    assert codec.validate("b", token, now=object()) is False  # type: ignore[arg-type]
    assert codec.validate(None, token, now=1030) is False  # type: ignore[arg-type]


@pytest.mark.parametrize("now", [float("inf"), float("-inf"), float("nan"), 10**400])
def test_validate_never_raises_on_non_finite_or_overflowing_now(now: object) -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint("b", ttl_seconds=60, now=1000)
    # int(inf) is OverflowError, int(nan) is ValueError, int(10**400) is fine
    # but far past the expiry: every case is a plain False, never an exception.
    assert codec.validate("b", token, now=now) is False  # type: ignore[arg-type]


# ------------------------------------------------------------------ mint


def test_mint_embeds_expiry_and_explicit_nonce() -> None:
    token = CsrfCodec(SECRET).mint("b", ttl_seconds=60, now=1000, nonce="fixed")
    assert token.startswith("fixed.1060.")


def test_default_nonce_is_random() -> None:
    codec = CsrfCodec(SECRET)
    first = codec.mint("b", ttl_seconds=60, now=1000)
    second = codec.mint("b", ttl_seconds=60, now=1000)
    assert first != second
    assert first.split(".")[1] == second.split(".")[1]


@pytest.mark.parametrize("binding", [None, 1, b"b"])
def test_mint_rejects_non_text_binding(binding: object) -> None:
    with pytest.raises(ValueError):
        CsrfCodec(SECRET).mint(binding, ttl_seconds=60)  # type: ignore[arg-type]


@pytest.mark.parametrize("ttl", [0, -1, True, 1.5, "60"])
def test_mint_rejects_bad_ttl(ttl: object) -> None:
    with pytest.raises(ValueError):
        CsrfCodec(SECRET).mint("b", ttl_seconds=ttl)  # type: ignore[arg-type]


@pytest.mark.parametrize("now", [True, 1.5, "1000"])
def test_mint_rejects_bad_clock(now: object) -> None:
    with pytest.raises(ValueError):
        CsrfCodec(SECRET).mint("b", ttl_seconds=60, now=now)  # type: ignore[arg-type]


@pytest.mark.parametrize("nonce", ["", "nönce", "a.b", 1])
def test_mint_rejects_bad_nonce(nonce: object) -> None:
    with pytest.raises(ValueError):
        CsrfCodec(SECRET).mint("b", ttl_seconds=60, nonce=nonce)  # type: ignore[arg-type]


def test_mint_rejects_token_over_configured_limit() -> None:
    codec = CsrfCodec(SECRET, max_token_len=10)
    with pytest.raises(ValueError):
        codec.mint("b", ttl_seconds=60, nonce="nonce")


def test_mint_accepts_bytearray_and_memoryview_secrets() -> None:
    token = CsrfCodec(bytearray(SECRET)).mint("b", ttl_seconds=60, now=1000)
    assert CsrfCodec(memoryview(SECRET)).validate("b", token, now=1030) is True


# ------------------------------------------------------------ constructor


@pytest.mark.parametrize("secret", [b"", bytearray(), None, "secret", 1])
def test_constructor_rejects_bad_secret(secret: object) -> None:
    with pytest.raises(ValueError):
        CsrfCodec(secret)  # type: ignore[arg-type]


@pytest.mark.parametrize("version", ["", None, 1])
def test_constructor_rejects_bad_version(version: object) -> None:
    with pytest.raises(ValueError):
        CsrfCodec(SECRET, token_version=version)  # type: ignore[arg-type]


@pytest.mark.parametrize("limit", [0, -1, True, 1.5, "256"])
def test_constructor_rejects_bad_max_token_len(limit: object) -> None:
    with pytest.raises(ValueError):
        CsrfCodec(SECRET, max_token_len=limit)  # type: ignore[arg-type]


@pytest.mark.parametrize("nonce_bytes", [0, -1, True, 1.5, "16"])
def test_constructor_rejects_bad_nonce_bytes(nonce_bytes: object) -> None:
    with pytest.raises(ValueError):
        CsrfCodec(SECRET, nonce_bytes=nonce_bytes)  # type: ignore[arg-type]


def test_properties_and_repr_hide_the_secret() -> None:
    codec = CsrfCodec(SECRET, token_version="v-test", max_token_len=300, nonce_bytes=8)
    assert codec.token_version == "v-test"
    assert codec.max_token_len == 300
    assert codec.nonce_bytes == 8
    text = repr(codec)
    assert "v-test" in text
    assert "300" in text
    assert SECRET.decode() not in text


# ------------------------------------------------------------ valid_values


def test_valid_values_accepts_matching_pair() -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint(session_binding("raw-session"), ttl_seconds=60)
    assert (
        codec.valid_values(session_token="raw-session", csrf_cookie=token, csrf_header=token)
        is True
    )


def test_valid_values_rejects_mismatch_and_missing() -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint(session_binding("raw-session"), ttl_seconds=60)
    assert (
        codec.valid_values(session_token="raw-session", csrf_cookie=token, csrf_header="other")
        is False
    )
    assert (
        codec.valid_values(session_token="raw-session", csrf_cookie=token, csrf_header=None)
        is False
    )
    assert (
        codec.valid_values(session_token="raw-session", csrf_cookie=None, csrf_header=token)
        is False
    )
    assert (
        codec.valid_values(session_token="other-session", csrf_cookie=token, csrf_header=token)
        is False
    )


def test_valid_values_uses_a_custom_binding() -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint("fixed", ttl_seconds=60)
    assert (
        codec.valid_values(
            session_token=None,
            csrf_cookie=token,
            csrf_header=token,
            binding=lambda _: "fixed",
        )
        is True
    )


def test_valid_values_fails_closed_when_binding_raises_or_is_not_text() -> None:
    codec = CsrfCodec(SECRET)
    token = codec.mint("fixed", ttl_seconds=60)

    def boom(_: str | None) -> str:
        raise RuntimeError("host bug")

    assert (
        codec.valid_values(session_token=None, csrf_cookie=token, csrf_header=token, binding=boom)
        is False
    )
    assert (
        codec.valid_values(
            session_token=None,
            csrf_cookie=token,
            csrf_header=token,
            binding=lambda _: None,  # type: ignore[return-value]
        )
        is False
    )


def test_valid_values_non_ascii_pair_is_a_plain_mismatch() -> None:
    codec = CsrfCodec(SECRET)
    assert codec.valid_values(session_token=None, csrf_cookie="tökén", csrf_header="tökén") is False
