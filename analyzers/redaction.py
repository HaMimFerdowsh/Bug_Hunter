"""Redaction: mask secrets before code leaves the machine. Never logs source code."""
from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_SECRET_WORDS = ("password", "passwd", "secret", "api_key", "apikey", "token", "access_key", "private_key")
_ASSIGN_STR = re.compile(
    r"(\b([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=\s*)([\"'])(?:(?!\3|\\).|\\.)*\3"
)
_SK = re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b")
_AKIA = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_LONG_TOKEN = re.compile(r"\b[A-Za-z0-9_\-]{32,}\b")
_BEARER = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9_\-\.]{10,}")


def redact_code(source: str) -> tuple[str, int]:
    """Return (redacted_code, number_of_redactions). Placeholders are not re-counted."""
    count = 0

    def _assign_sub(m: re.Match) -> str:
        nonlocal count
        if not any(w in m.group(2).lower() for w in _SECRET_WORDS):
            return m.group(0)
        count += 1
        return f"{m.group(1)}{m.group(3)}{REDACTED}{m.group(3)}"

    text = _ASSIGN_STR.sub(_assign_sub, source)

    def _count_sub(pattern: re.Pattern, repl: str, s: str) -> str:
        nonlocal count

        def sub(m: re.Match) -> str:
            nonlocal count
            if REDACTED in m.group(0):
                return m.group(0)
            count += 1
            return repl

        return pattern.sub(sub, s)

    text = _count_sub(_BEARER, r"\g<1>" + REDACTED, text)
    text = _count_sub(_SK, REDACTED, text)
    text = _count_sub(_AKIA, REDACTED, text)

    # Long random-looking tokens: require a mix of letters and digits.
    def _long_sub(m: re.Match) -> str:
        nonlocal count
        token = m.group(0)
        if REDACTED in token:
            return token
        if any(c.isdigit() for c in token) and any(c.isalpha() for c in token):
            count += 1
            return REDACTED
        return token

    text = _LONG_TOKEN.sub(_long_sub, text)
    return text, count
