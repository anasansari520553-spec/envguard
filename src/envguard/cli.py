"""Command-line interface for envguard."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from . import __version__
from .checker import Report, check_env, diff_env, generate_example, scan_secrets, sync_env


def _print_report(report: Report, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report.to_dict(), indent=2))
        return

    if not report.findings:
        print(f"OK: {report.env_file} passed all checks.")
        return

    for f in report.findings:
        loc = f":{f.line}" if f.line is not None else ""
        print(f"[{f.severity.upper()}] {f.code}{loc} — {f.message}")

    print(
        f"\nSummary: {len(report.errors)} error(s), {len(report.warnings)} warning(s)."
    )


def _cmd_check(args: argparse.Namespace) -> int:
    env_file = Path(args.env)
    example_file = Path(args.example)
    if not env_file.exists():
        print(f"Error: env file not found: {env_file}", file=sys.stderr)
        return 2
    if not example_file.exists():
        print(f"Error: example file not found: {example_file}", file=sys.stderr)
        return 2

    report = check_env(
        env_file,
        example_file,
        strict=args.strict,
        allow_empty=args.allow_empty,
    )
    _print_report(report, as_json=args.json)
    return 0 if report.ok else 1


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.file)
    if not target.exists():
        print(f"Error: file not found: {target}", file=sys.stderr)
        return 2

    report = scan_secrets(target)
    _print_report(report, as_json=args.json)
    return 0 if report.ok else 1


def _cmd_init(args: argparse.Namespace) -> int:
    env_file = Path(args.env)
    out_file = Path(args.output)
    if not env_file.exists():
        print(f"Error: env file not found: {env_file}", file=sys.stderr)
        return 2
    if out_file.exists() and not args.force:
        print(
            f"Error: output file already exists: {out_file} (use --force to overwrite)",
            file=sys.stderr,
        )
        return 2

    out_file.write_text(generate_example(env_file), encoding="utf-8")
    print(f"Wrote redacted template to {out_file}")
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    env_file = Path(args.env)
    example_file = Path(args.example)
    if not example_file.exists():
        print(f"Error: example file not found: {example_file}", file=sys.stderr)
        return 2

    missing = sync_env(env_file, example_file, dry_run=args.dry_run)
    if not missing:
        print(f"OK: {env_file} is already in sync with {example_file}.")
        return 0

    if args.dry_run:
        print(f"Would add {len(missing)} missing key(s) to {env_file}:")
    else:
        print(f"Added {len(missing)} missing key(s) to {env_file}:")
    for key in missing:
        print(f"  + {key}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    left_file = Path(args.left)
    right_file = Path(args.right)
    if not left_file.exists():
        print(f"Error: file not found: {left_file}", file=sys.stderr)
        return 2
    if not right_file.exists():
        print(f"Error: file not found: {right_file}", file=sys.stderr)
        return 2

    diff = diff_env(left_file, right_file)
    if args.json:
        print(json.dumps(diff.to_dict(show_values=args.show_values), indent=2))
        return 1 if (args.exit_code and diff.has_changes) else 0

    if not diff.has_changes:
        print(f"OK: {left_file} and {right_file} have identical keys and values.")
        return 0

    for key in diff.added:
        print(f"+ {key} (added in {right_file.name})")
    for key in diff.removed:
        print(f"- {key} (removed from {right_file.name})")
    for key in diff.changed:
        if args.show_values:
            old_val = diff.left_values[key]
            new_val = diff.right_values[key]
            print(f"~ {key}: {old_val!r} -> {new_val!r}")
        else:
            print(f"~ {key} (value changed; pass --show-values to reveal)")

    print(
        f"\nSummary: {len(diff.added)} added, {len(diff.removed)} removed, {len(diff.changed)} changed."
    )
    return 1 if args.exit_code else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envguard",
        description="Zero-dependency .env validator, drift checker, and secret scanner.",
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Validate .env against .env.example")
    p_check.add_argument("--env", default=".env", help="Path to .env file (default: .env)")
    p_check.add_argument(
        "--example",
        default=".env.example",
        help="Path to example template (default: .env.example)",
    )
    p_check.add_argument(
        "--strict",
        action="store_true",
        help="Treat extra keys and empty values as errors",
    )
    p_check.add_argument(
        "--allow-empty",
        action="store_true",
        help="Do not flag empty values as warnings",
    )
    p_check.add_argument("--json", action="store_true", help="Output report as JSON")
    p_check.set_defaults(func=_cmd_check)

    p_scan = sub.add_parser("scan", help="Scan an env file for leaked secrets")
    p_scan.add_argument(
        "file",
        nargs="?",
        default=".env.example",
        help="File to scan (default: .env.example)",
    )
    p_scan.add_argument("--json", action="store_true", help="Output report as JSON")
    p_scan.set_defaults(func=_cmd_scan)

    p_init = sub.add_parser(
        "init", help="Generate a redacted .env.example from an existing .env file"
    )
    p_init.add_argument("--env", default=".env", help="Source .env file (default: .env)")
    p_init.add_argument(
        "--output",
        default=".env.example",
        help="Destination file (default: .env.example)",
    )
    p_init.add_argument(
        "--force", action="store_true", help="Overwrite output file if it exists"
    )
    p_init.set_defaults(func=_cmd_init)

    p_sync = sub.add_parser(
        "sync", help="Append missing keys from .env.example into .env"
    )
    p_sync.add_argument("--env", default=".env", help="Path to .env file (default: .env)")
    p_sync.add_argument(
        "--example",
        default=".env.example",
        help="Path to example template (default: .env.example)",
    )
    p_sync.add_argument(
        "--dry-run",
        action="store_true",
        help="Show which keys would be added without modifying .env",
    )
    p_sync.set_defaults(func=_cmd_sync)

    p_diff = sub.add_parser(
        "diff", help="Compare two env files (values redacted by default)"
    )
    p_diff.add_argument("left", help="Base env file (e.g. .env.example or .env.staging)")
    p_diff.add_argument("right", help="Target env file (e.g. .env or .env.production)")
    p_diff.add_argument(
        "--show-values",
        action="store_true",
        help="Display old and new values for changed keys (use with caution)",
    )
    p_diff.add_argument(
        "--exit-code",
        action="store_true",
        help="Return exit code 1 when differences are found (useful in CI)",
    )
    p_diff.add_argument("--json", action="store_true", help="Output diff as JSON")
    p_diff.set_defaults(func=_cmd_diff)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
