# envguard

Zero-dependency CLI to validate `.env` files against `.env.example`, catch config drift in CI, validate types from inline comments, and scan templates for leaked secrets.

## Why envguard?

- **Zero runtime dependencies** — pure Python stdlib (`>=3.9`).
- **Drift checks** — catches missing keys, extra undocumented keys, and empty values.
- **Inline type rules** — validate `int`, `float`, `port`, `bool`, `url`, `email`, `minlen`, and `enum` right inside `.env.example` comments.
- **Secret scanning** — flags accidentally committed API keys and tokens in `.env.example`.
- **Safe template generation** — `envguard init` creates a redacted `.env.example` from your local `.env`.
- **Safe sync** — `envguard sync` appends missing keys from `.env.example` into `.env` (with `--dry-run`) without touching existing values.
- **Secret-safe diff** — `envguard diff` compares two env files with values redacted by default (`--show-values` to opt in, `--exit-code` for CI).
- **Pre-commit & CI-friendly** — ships `.pre-commit-hooks.yaml`, clear exit codes (`0` pass, `1` validation error, `2` file error), and `--json` output.

## Installation

```bash
pip install -e .
```

Or run directly without installing:

```bash
PYTHONPATH=src python -m envguard --help
```

## Quick Start

### 1. Validate `.env` against `.env.example`

```bash
envguard check
envguard check --env .env --example .env.example --strict
envguard check --json
```

### 2. Add inline validation rules in `.env.example`

```dotenv
# @envguard: type=port required
PORT=3000

# @envguard: type=url required
DATABASE_URL=postgres://user:pass@localhost:5432/app

NODE_ENV=development # @envguard: enum=development,staging,production
ADMIN_EMAIL=admin@example.com # @envguard: type=email
JWT_SECRET=your_jwt_secret_here # @envguard: required minlen=32
```

Supported rule directives:

| Rule | Example | Description |
| --- | --- | --- |
| `required` | `required` | Key must have a non-empty value |
| `type` | `type=port` | One of `int`, `float`, `port`, `bool`, `url`, `email` |
| `minlen` | `minlen=16` | Minimum string length |
| `enum` | `enum=dev,prod` | Comma-separated allowed values |

### 3. Scan `.env.example` for leaked secrets

```bash
envguard scan .env.example
```

Detects common high-confidence patterns (OpenAI keys, GitHub tokens, AWS access keys, Stripe live keys, Slack tokens, Google API keys, private key blocks) while ignoring obvious placeholders.

### 4. Generate a redacted `.env.example`

```bash
envguard init --env .env --output .env.example
```

Automatically redacts values for sensitive keys (`SECRET`, `TOKEN`, `PASSWORD`, `API_KEY`, etc.) or values matching secret patterns.

### 5. Sync missing keys into `.env`

```bash
envguard sync --dry-run
envguard sync --env .env --example .env.example
```

Appends keys present in `.env.example` that are missing from `.env` while keeping your existing lines, comments, and values intact.

### 6. Diff two env files safely

```bash
envguard diff .env.staging .env.production
envguard diff .env.staging .env.production --json --exit-code
envguard diff .env.staging .env.production --show-values
```

Values for changed keys are redacted by default so secrets are not printed into CI logs.

### 7. Use with `pre-commit`

Add this to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/anasansari520553-spec/envguard
    rev: v0.3.0
    hooks:
      - id: envguard-scan
```

## GitHub Actions Example

```yaml
name: Env Check
on: [push, pull_request]
jobs:
  envguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install .
      - run: envguard scan .env.example
```

## Development

Run the test suite:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
