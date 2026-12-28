"""Allow running envguard with `python -m envguard`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
