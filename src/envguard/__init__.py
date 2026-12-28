"""envguard: Zero-dependency .env validator, drift checker, and secret scanner."""

__version__ = "0.2.0"

from .checker import Finding, Report, check_env, generate_example, scan_secrets, sync_env
from .parser import EnvEntry, parse_env_file, parse_env_text

__all__ = [
    "__version__",
    "EnvEntry",
    "Finding",
    "Report",
    "check_env",
    "generate_example",
    "parse_env_file",
    "parse_env_text",
    "scan_secrets",
    "sync_env",
]
