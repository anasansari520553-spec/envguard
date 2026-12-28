"""Core comparison, secret-scanning, and .env.example generation logic."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

from .parser import EnvEntry, parse_env_file
from .rules import detect_secret_in_value, is_sensitive_key, validate_value


@dataclass
class Finding:
    """A single validation finding."""

    severity: str  # "error" | "warning"
    code: str
    message: str
    key: str | None = None
    line: int | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class Report:
    """Aggregated result of an envguard check or scan."""

    env_file: str
    example_file: str | None = None
    findings: list[Finding] = field(default_factory=list)

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "error"]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "warning"]

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "env_file": self.env_file,
            "example_file": self.example_file,
            "ok": self.ok,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "findings": [f.to_dict() for f in self.findings],
        }


def check_env(
    env_path: str | Path,
    example_path: str | Path,
    *,
    strict: bool = False,
    allow_empty: bool = False,
) -> Report:
    """Compare an env file against an example template and validate values."""
    env_path = Path(env_path)
    example_path = Path(example_path)
    report = Report(env_file=str(env_path), example_file=str(example_path))

    env_entries, env_warnings = parse_env_file(env_path)
    example_entries, ex_warnings = parse_env_file(example_path)

    for line_no, msg in env_warnings:
        report.findings.append(Finding("warning", "ENV_SYNTAX", msg, line=line_no))
    for line_no, msg in ex_warnings:
        report.findings.append(
            Finding("warning", "EXAMPLE_SYNTAX", f"[example] {msg}", line=line_no)
        )

    for key, ex_entry in example_entries.items():
        if key not in env_entries:
            report.findings.append(
                Finding(
                    "error",
                    "MISSING_KEY",
                    f"Missing required key {key!r} (defined in {example_path.name}:{ex_entry.line})",
                    key=key,
                    line=ex_entry.line,
                )
            )
            continue

        actual = env_entries[key]
        if not actual.value.strip() and not allow_empty:
            report.findings.append(
                Finding(
                    "error" if ex_entry.rules.get("required") or strict else "warning",
                    "EMPTY_VALUE",
                    f"Key {key!r} has an empty value",
                    key=key,
                    line=actual.line,
                )
            )

        for rule_err in validate_value(key, actual.value, ex_entry.rules):
            report.findings.append(
                Finding("error", "INVALID_VALUE", rule_err, key=key, line=actual.line)
            )

    for key, actual in env_entries.items():
        if key not in example_entries:
            report.findings.append(
                Finding(
                    "error" if strict else "warning",
                    "EXTRA_KEY",
                    f"Key {key!r} is present in {env_path.name} but missing from {example_path.name}",
                    key=key,
                    line=actual.line,
                )
            )

    return report


def scan_secrets(path: str | Path) -> Report:
    """Scan an env template (or any env file) for likely committed secrets."""
    target = Path(path)
    report = Report(env_file=str(target))
    entries, warnings = parse_env_file(target)

    for line_no, msg in warnings:
        report.findings.append(Finding("warning", "SYNTAX", msg, line=line_no))

    for key, entry in entries.items():
        reason = detect_secret_in_value(key, entry.value)
        if reason:
            report.findings.append(
                Finding(
                    "error",
                    "SECRET_DETECTED",
                    f"Potential secret in {key!r}: {reason}",
                    key=key,
                    line=entry.line,
                )
            )
    return report


def _redact_entry(entry: EnvEntry) -> str:
    """Return a safe placeholder value for a generated .env.example line."""
    if is_sensitive_key(entry.key) or detect_secret_in_value(entry.key, entry.value):
        return f"your_{entry.key.lower()}_here"
    return entry.value


def generate_example(env_path: str | Path) -> str:
    """Generate a redacted .env.example string from an existing .env file."""
    entries, _ = parse_env_file(env_path)
    lines = [
        "# Generated by envguard — review placeholders before committing.",
        "",
    ]
    for entry in entries.values():
        safe_value = _redact_entry(entry)
        if entry.quoted:
            lines.append(f'{entry.key}="{safe_value}"')
        else:
            lines.append(f"{entry.key}={safe_value}")
    lines.append("")
    return "\n".join(lines)
