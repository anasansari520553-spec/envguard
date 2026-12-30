"""envguard: Zero-dependency .env validator, drift checker, and secret scanner."""

__version__ = "0.3.0"

from .checker import (
    DiffResult,
    Finding,
    Report,
    check_env,
    diff_env,
    generate_example,
    scan_secrets,
    sync_env,
)
from .parser import EnvEntry, parse_env_file, parse_env_text

__all__ = [
    "__version__",
    "DiffResult",
    "EnvEntry",
    "Finding",
    "Report",
    "check_env",
    "diff_env",
    "generate_example",
    "parse_env_file",
    "parse_env_text",
    "scan_secrets",
    "sync_env",
]
