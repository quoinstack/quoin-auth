"""Constant-time text comparison shared by every auth boundary."""

from __future__ import annotations

import hmac


def constant_time_equals(left: object, right: object) -> bool:
    """Return whether two text values are equal, in constant time.

    Only ``str`` operands can compare equal; ``None``, bytes, numbers and
    any other object return ``False``. Both values are encoded to UTF-8
    bytes first because :func:`hmac.compare_digest` rejects non-ASCII
    ``str``. Lone surrogates are encoded with ``surrogatepass`` so hostile
    input can never make this raise.
    """
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return hmac.compare_digest(
        left.encode("utf-8", "surrogatepass"),
        right.encode("utf-8", "surrogatepass"),
    )
