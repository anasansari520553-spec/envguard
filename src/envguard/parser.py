"""Parser for .env and .env.example files with optional inline type rules.

Supports inline annotations in the comment immediately above a key or at the end
of a line using `@envguard:` syntax, e.g.:

    # @envguard: type=port required
    PORT=3000

    DATABASE_URL=postgres://user:pass@localhost/db  # @envguard: type=url required
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re

_EXPORT_RE = re.compile(r"^\s*export\s+")
_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_RULE_RE = re.compile(r"@envguard:\s*(.+)$", re.IGNORECASE)


@dataclass
class EnvEntry:
    """A single parsed key/value entry from an env file."""

    key: str
    value: str
    line: int
    comment: str = ""
    rules: dict[str, str | bool] = field(default_factory=dict)
    quoted: bool = False


def parse_rule_string(raw: str) -> dict[str, str | bool]:
    """Parse key=value or flag tokens from an `@envguard:` comment directive."""
    rules: dict[str, str | bool] = {}
    for token in raw.strip().split():
        if "=" in token:
            name, val = token.split("=", 1)
            rules[name.strip().lower()] = val.strip()
        else:
            rules[token.strip().lower()] = True
    return rules


def _split_value_and_comment(raw_value: str) -> tuple[str, str, bool]:
    """Extract value, trailing inline comment, and whether the value was quoted."""
    s = raw_value.lstrip()
    if not s:
        return "", "", False

    quote = s[0]
    if quote in ('"', "'"):
        chars: list[str] = []
        escaped = False
        i = 1
        while i < len(s):
            ch = s[i]
            if escaped:
                if quote == '"' and ch == "n":
                    chars.append("\n")
                elif quote == '"' and ch == "t":
                    chars.append("\t")
                else:
                    chars.append(ch)
                escaped = False
            elif quote == '"' and ch == "\\":
                escaped = True
            elif ch == quote:
                rest = s[i + 1 :].strip()
                comment = rest[1:].strip() if rest.startswith("#") else ""
                return "".join(chars), comment, True
            else:
                chars.append(ch)
            i += 1
        # Unterminated quote: keep content as-is rather than crashing.
        return "".join(chars), "", True

    # Unquoted value: inline comments start at whitespace followed by '#'.
    comment_idx = -1
    for i, ch in enumerate(s):
        if ch == "#" and (i == 0 or s[i - 1].isspace()):
            comment_idx = i
            break
    if comment_idx >= 0:
        return s[:comment_idx].rstrip(), s[comment_idx + 1 :].strip(), False
    return s.rstrip(), "", False


def parse_env_text(text: str) -> tuple[dict[str, EnvEntry], list[tuple[int, str]]]:
    """Parse env file text.

    Returns a tuple of:
      - mapping of key -> EnvEntry (last occurrence wins if duplicated)
      - list of (line_number, warning_message) for syntax issues or duplicates
    """
    entries: dict[str, EnvEntry] = {}
    warnings: list[tuple[int, str]] = []
    pending_comments: list[str] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            pending_comments.clear()
            continue
        if stripped.startswith("#"):
            pending_comments.append(stripped[1:].strip())
            continue

        body = _EXPORT_RE.sub("", raw_line, count=1)
        if "=" not in body:
            warnings.append((line_no, f"Malformed line (missing '='): {stripped}"))
            pending_comments.clear()
            continue

        raw_key, raw_value = body.split("=", 1)
        key = raw_key.strip()
        if not _KEY_RE.match(key):
            warnings.append((line_no, f"Invalid variable name: {key!r}"))
            pending_comments.clear()
            continue

        value, inline_comment, quoted = _split_value_and_comment(raw_value)
        combined_comments = " ".join(
            part for part in [*pending_comments, inline_comment] if part
        )

        rules: dict[str, str | bool] = {}
        for comment in [*pending_comments, inline_comment]:
            match = _RULE_RE.search(comment)
            if match:
                rules.update(parse_rule_string(match.group(1)))

        if key in entries:
            warnings.append(
                (line_no, f"Duplicate key {key!r} (previously defined on line {entries[key].line})")
            )

        entries[key] = EnvEntry(
            key=key,
            value=value,
            line=line_no,
            comment=combined_comments,
            rules=rules,
            quoted=quoted,
        )
        pending_comments.clear()

    return entries, warnings


def parse_env_file(path: str | Path) -> tuple[dict[str, EnvEntry], list[tuple[int, str]]]:
    """Read and parse an env file from disk using UTF-8 encoding."""
    content = Path(path).read_text(encoding="utf-8")
    return parse_env_text(content)
