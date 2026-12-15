"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("PADP_DATA_DIR", str(BASE_DIR / "data")))
FRONTEND_DIR = Path(os.getenv("PADP_FRONTEND_DIR", str(BASE_DIR / "frontend")))
DEFAULT_DB_PATH = BASE_DIR / "phishing_platform.db"


def get_database_url() -> str:
    """Return the configured SQLAlchemy database URL."""
    env_url = os.getenv("DATABASE_URL")
    if env_url:
        return env_url
    return f"sqlite:///{DEFAULT_DB_PATH.as_posix()}"


APP_NAME = os.getenv("APP_NAME", "Phishing Awareness & Detection Platform")
APP_VERSION = os.getenv("APP_VERSION", "1.0.0")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
