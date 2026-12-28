"""Validation rules and secret-leak heuristics for environment variables."""

from __future__ import annotations

import re
from urllib.parse import urlparse

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_BOOL_VALUES = {"true", "false", "1", "0", "yes", "no", "on", "off"}

# Common placeholder markers that indicate a value is NOT a real secret.
_PLACEHOLDER_MARKERS = (
    "your_",
    "your-",
    "changeme",
    "change_me",
    "change-me",
    "example",
    "placeholder",
    "replace_me",
    "replace-me",
    "todo",
    "dummy",
    "sample",
    "test_key",
    "xxx",
    "***",
    "<",
)

# High-confidence secret patterns commonly leaked into .env.example files.
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]

_SENSITIVE_KEY_HINTS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "AUTH_KEY",
    "ACCESS_KEY",
    "CREDENTIALS",
)


def is_placeholder(value: str) -> bool:
    """Return True if a value looks empty or like a safe documentation placeholder."""
    stripped = value.strip()
    if not stripped:
        return True
    lowered = stripped.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    if lowered in {"none", "null", "n/a", "localhost"}:
        return True
    return False


def is_sensitive_key(key: str) -> bool:
    """Return True if the environment variable name suggests a secret."""
    upper = key.upper()
    return any(hint in upper for hint in _SENSITIVE_KEY_HINTS)


def validate_value(key: str, value: str, rules: dict[str, str | bool]) -> list[str]:
    """Validate a variable's value against declared `@envguard:` rules."""
    errors: list[str] = []

    required = bool(rules.get("required", False))
    if not value.strip():
        if required:
            errors.append(f"{key} is required but empty")
        return errors

    expected_type = rules.get("type")
    if isinstance(expected_type, str):
        t = expected_type.lower()
        if t == "int":
            try:
                int(value)
            except ValueError:
                errors.append(f"{key} must be an integer (got {value!r})")
        elif t == "float":
            try:
                float(value)
            except ValueError:
                errors.append(f"{key} must be a number (got {value!r})")
        elif t == "port":
            try:
                port = int(value)
                if not (1 <= port <= 65535):
                    errors.append(f"{key} must be a port between 1 and 65535 (got {port})")
            except ValueError:
                errors.append(f"{key} must be a valid port number (got {value!r})")
        elif t == "bool":
            if value.strip().lower() not in _BOOL_VALUES:
                errors.append(
                    f"{key} must be a boolean ({', '.join(sorted(_BOOL_VALUES))})"
                )
        elif t == "url":
            parsed = urlparse(value)
            if not (parsed.scheme and parsed.netloc):
                errors.append(f"{key} must be a valid URL with scheme and host (got {value!r})")
        elif t == "email":
            if not _EMAIL_RE.match(value.strip()):
                errors.append(f"{key} must be a valid email address (got {value!r})")

    min_len = rules.get("minlen")
    if isinstance(min_len, str):
        try:
            minimum = int(min_len)
            if len(value) < minimum:
                errors.append(f"{key} must be at least {minimum} characters long")
        except ValueError:
            pass

    enum_vals = rules.get("enum")
    if isinstance(enum_vals, str):
        allowed = [item.strip() for item in enum_vals.split(",") if item.strip()]
        if allowed and value not in allowed:
            errors.append(f"{key} must be one of {allowed} (got {value!r})")

    return errors


def detect_secret_in_value(key: str, value: str) -> str | None:
    """Return a reason string if value looks like a real secret, else None."""
    if is_placeholder(value):
        return None
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(value):
            return f"matches {label} pattern"
    return None
