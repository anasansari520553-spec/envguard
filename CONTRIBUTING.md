# Contributing to envguard

Thanks for your interest in contributing!

## Local Setup

```bash
git clone https://github.com/<your-username>/envguard.git
cd envguard
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Guidelines

1. Keep **zero runtime dependencies** (Python standard library only).
2. Add unit tests in `tests/` for new rules, commands, or bug fixes.
3. Support Python 3.9+ syntax (`from __future__ import annotations`).
4. Never commit real secrets or API keys in tests or examples.

## Pull Requests

- Open an issue first for larger changes.
- Keep pull requests focused and include a short description of what changed and how you tested it.
