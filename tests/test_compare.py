"""Behavior of constant_time_equals."""

from quoin_auth.compare import constant_time_equals


def test_equal_text() -> None:
    assert constant_time_equals("token", "token") is True


def test_different_text() -> None:
    assert constant_time_equals("token", "tokeN") is False


def test_different_lengths() -> None:
    assert constant_time_equals("a", "aa") is False


def test_empty_strings_are_equal() -> None:
    assert constant_time_equals("", "") is True


def test_unicode_text() -> None:
    value = "tökén-秘密-🔐"
    assert constant_time_equals(value, value) is True
    assert constant_time_equals(value, value + "x") is False
    assert constant_time_equals("tökén", "token") is False


def test_non_text_never_compares_equal() -> None:
    for value in (None, b"token", 1, 1.0, object(), ["token"]):
        assert constant_time_equals(value, value) is False
        assert constant_time_equals(value, "token") is False
        assert constant_time_equals("token", value) is False


def test_lone_surrogates_do_not_raise() -> None:
    assert constant_time_equals("\ud800", "\ud800") is True
    assert constant_time_equals("\ud800", "\ud801") is False
