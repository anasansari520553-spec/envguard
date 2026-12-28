# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-28

### Added
- Zero-dependency `.env` parser supporting quotes, escapes, `export` prefixes, inline comments, and `@envguard:` rules.
- `envguard check` command for drift checks and inline rule validation (`int`, `float`, `port`, `bool`, `url`, `email`, `minlen`, `enum`, `required`).
- `envguard scan` command to detect likely leaked secrets in env templates.
- `envguard init` command to generate a redacted `.env.example` from an existing `.env` file.
- `--json` and `--strict` flags for CI workflows.
- Unit test suite and GitHub Actions CI workflow.
