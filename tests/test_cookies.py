"""Cookie attribute dictionaries."""

import pytest

from quoin_auth.cookies import clear_cookie_args, cookie_args, cookie_secure_for


@pytest.mark.parametrize(
    ("configured", "scheme", "expected"),
    [
        (True, "http", True),
        (True, "", True),
        (False, "https", True),
        (False, "HTTPS", True),
        (False, " https ", True),
        (False, "http", False),
        (False, "", False),
        (False, "ftp", False),
    ],
)
def test_cookie_secure_for(configured: bool, scheme: str, expected: bool) -> None:
    assert cookie_secure_for(configured=configured, scheme=scheme) is expected


def test_cookie_args_full_attribute_set() -> None:
    assert cookie_args(max_age=60, httponly=True, secure=True) == {
        "path": "/",
        "max_age": 60,
        "httponly": True,
        "secure": True,
        "samesite": "lax",
    }


def test_cookie_args_honours_host_policy() -> None:
    args = cookie_args(
        max_age=0,
        httponly=False,
        secure=False,
        samesite="strict",
        path="/auth",
    )
    assert args == {
        "path": "/auth",
        "max_age": 0,
        "httponly": False,
        "secure": False,
        "samesite": "strict",
    }


def test_cookie_args_normalises_truthy_flags() -> None:
    args = cookie_args(max_age=1, httponly=1, secure=1)  # type: ignore[arg-type]
    assert args["httponly"] is True
    assert args["secure"] is True


def test_cookie_args_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        cookie_args(max_age=-1, httponly=True, secure=True)
    with pytest.raises(ValueError):
        cookie_args(max_age=True, httponly=True, secure=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cookie_args(max_age=1, httponly=True, secure=True, samesite="none ")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cookie_args(max_age=1, httponly=True, secure=True, path="auth")


def test_clear_cookie_args_is_max_age_zero() -> None:
    args = clear_cookie_args(httponly=True, secure=True, samesite="none", path="/x")
    assert args == {
        "path": "/x",
        "max_age": 0,
        "httponly": True,
        "secure": True,
        "samesite": "none",
    }


def test_clear_cookie_args_rejects_bad_samesite() -> None:
    with pytest.raises(ValueError):
        clear_cookie_args(httponly=True, secure=True, samesite="laxx")  # type: ignore[arg-type]
