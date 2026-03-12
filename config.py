"""Configuration loader for web-reversing MCP server.

Reads API tokens and settings from a .env file in the project directory.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

_config_cache: dict | None = None


def get_config() -> dict:
    """Load and return configuration from .env file.

    Returns a dict with all configuration keys. Missing values default
    to empty strings (or noted defaults). The result is cached after
    the first call.
    """
    global _config_cache
    if _config_cache is not None:
        return _config_cache

    # Load .env from the same directory as this file
    env_path = Path(__file__).parent / ".env"
    load_dotenv(env_path)

    _config_cache = {
        # HackerOne
        "H1_API_TOKEN": os.getenv("H1_API_TOKEN", ""),
        "H1_USERNAME": os.getenv("H1_USERNAME", ""),
        # Hack The Box
        "HTB_API_TOKEN": os.getenv("HTB_API_TOKEN", ""),
        # Bugcrowd
        "BUGCROWD_API_TOKEN": os.getenv("BUGCROWD_API_TOKEN", ""),
        # CTFd
        "CTFD_URL": os.getenv("CTFD_URL", ""),
        "CTFD_API_TOKEN": os.getenv("CTFD_API_TOKEN", ""),
        # Scope
        "SCOPE_FILE": os.getenv("SCOPE_FILE", "scope.txt"),
    }

    return _config_cache
