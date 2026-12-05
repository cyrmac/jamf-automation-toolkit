"""macOS version comparisons that tolerate the strings Jamf and sw_vers return."""

from __future__ import annotations


def parse_version(value: str) -> tuple[int, ...]:
    """Parse ``15.2.1`` or ``15.3.1 (a)`` into a tuple of integers.

    A non-numeric suffix on a component is ignored (``1 (a)`` becomes ``1``).
    Raises ValueError when nothing numeric was found.
    """
    parts: list[int] = []
    for piece in value.strip().split("."):
        digits = ""
        for char in piece.strip():
            if char.isdigit():
                digits += char
            else:
                break
        if not digits:
            break
        parts.append(int(digits))
    if not parts:
        raise ValueError(f"not a version: {value!r}")
    return tuple(parts)


def version_gte(current: str, minimum: str) -> bool:
    """True when ``current`` is greater than or equal to ``minimum``."""
    left = parse_version(current)
    right = parse_version(minimum)
    width = max(len(left), len(right))
    left = left + (0,) * (width - len(left))
    right = right + (0,) * (width - len(right))
    return left >= right
