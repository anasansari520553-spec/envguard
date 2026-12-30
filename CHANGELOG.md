# Changelog

All notable changes to this project will be documented in this file.

## [0.3.0] - 2026-12-30

### Added
- `envguard diff <left> <right>` command (and `diff_env()` / `DiffResult` API) to compare two env files and report added, removed, and changed keys.
- Safe redaction by default for changed values so secrets never leak in terminal or CI logs; opt in with `--show-values`.
- `--exit-code` and `--json` flags for `envguard diff` in CI pipelines.

## [0.2.0] - 2026-12-28

### Added
- `envguard sync` command (and `sync_env()` API) to append keys missing from `.env` using `.env.example` values while preserving existing lines and comments.
- `--dry-run` flag for `envguard sync` to preview changes without modifying `.env`.
- `.pre-commit-hooks.yaml` exposing the `envguard-scan` hook for pre-commit secret checks on env templates.

## [0.1.0] - 2026-12-28

### Added
- Zero-dependency `.env` parser supporting quotes, escapes, `export` prefixes, inline comments, and `@envguard:` rules.
- `envguard check` command for drift checks and inline rule validation (`int`, `float`, `port`, `bool`, `url`, `email`, `minlen`, `enum`, `required`).
- `envguard scan` command to detect likely leaked secrets in env templates.
- `envguard init` command to generate a redacted `.env.example` from an existing `.env` file.
- `--json` and `--strict` flags for CI workflows.
- Unit test suite and GitHub Actions CI workflow.
