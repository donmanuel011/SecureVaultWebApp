"""
SecureVault – Application Configuration
========================================
All secrets are loaded from environment variables / .env file.
Never hardcode credentials or secrets here.
"""

import os
from datetime import timedelta
from dotenv import load_dotenv

# Load .env file into the environment
load_dotenv()


class Config:
    """Base configuration shared across all environments."""

    # ── Flask Core ────────────────────────────────────────────────────────────
    SECRET_KEY: str = os.environ.get("SECRET_KEY", "")
    if not SECRET_KEY:
        raise RuntimeError(
            "SECRET_KEY environment variable is not set. "
            "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
        )

    # ── Database ──────────────────────────────────────────────────────────────
    SQLALCHEMY_DATABASE_URI: str = os.environ.get(
        "DATABASE_URL", "sqlite:///securevault.db"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS: bool = False

    # ── File Uploads ──────────────────────────────────────────────────────────
    UPLOAD_FOLDER: str = os.environ.get("UPLOAD_FOLDER", "uploads")
    MAX_CONTENT_LENGTH: int = int(
        os.environ.get("MAX_CONTENT_LENGTH", 10 * 1024 * 1024)  # 10 MB
    )
    ALLOWED_EXTENSIONS: set = {
        "pdf", "txt", "doc", "docx", "xls", "xlsx",
        "png", "jpg", "jpeg", "gif", "csv",
    }

    # ── Session & Cookie Security ─────────────────────────────────────────────
    SESSION_COOKIE_SECURE: bool = os.environ.get(
        "SESSION_COOKIE_SECURE", "False"
    ).lower() == "true"
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = os.environ.get(
        "SESSION_COOKIE_SAMESITE", "Lax"
    )
    PERMANENT_SESSION_LIFETIME: timedelta = timedelta(
        seconds=int(os.environ.get("PERMANENT_SESSION_LIFETIME", 1800))
    )
    SESSION_COOKIE_NAME: str = "sv_session"

    # ── WTForms / CSRF ────────────────────────────────────────────────────────
    WTF_CSRF_ENABLED: bool = True
    WTF_CSRF_TIME_LIMIT: int = 3600  # 1 hour

    # ── Rate Limiting ─────────────────────────────────────────────────────────
    RATELIMIT_STORAGE_URL: str = os.environ.get(
        "RATELIMIT_STORAGE_URL", "memory://"
    )
    RATELIMIT_DEFAULT: str = "200 per day;50 per hour"
    LOGIN_RATE_LIMIT: str = os.environ.get("LOGIN_RATE_LIMIT", "5 per minute")

    # ── Admin Seed ────────────────────────────────────────────────────────────
    SEED_ADMIN: bool = os.environ.get("SEED_ADMIN", "False").lower() == "true"
    ADMIN_EMAIL: str = os.environ.get("ADMIN_EMAIL", "")
    ADMIN_PASSWORD: str = os.environ.get("ADMIN_PASSWORD", "")

    # ── Logging ───────────────────────────────────────────────────────────────
    LOG_FOLDER: str = "logs"
    LOG_LEVEL: str = "INFO"


class DevelopmentConfig(Config):
    """Development-specific overrides."""
    DEBUG: bool = False  # Keep False even in dev to avoid Werkzeug debugger PIN exposure
    TESTING: bool = False
    SESSION_COOKIE_SECURE: bool = False  # Allow HTTP during local dev


class TestingConfig(Config):
    """Testing-specific overrides."""
    TESTING: bool = True
    WTF_CSRF_ENABLED: bool = False
    RATELIMIT_ENABLED: bool = False
    SQLALCHEMY_DATABASE_URI: str = "sqlite:///:memory:"
    UPLOAD_FOLDER: str = str(__import__('pathlib').Path(__import__('tempfile').gettempdir()) / "sv_test_uploads")
    SERVER_NAME: str = "localhost"
    APPLICATION_ROOT: str = "/"
    PREFERRED_URL_SCHEME: str = "http"


class ProductionConfig(Config):
    """Production-specific overrides."""
    DEBUG: bool = False
    TESTING: bool = False
    SESSION_COOKIE_SECURE: bool = True  # Enforce HTTPS cookies


config_map = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config() -> type:
    """Return the correct Config class based on FLASK_ENV."""
    env = os.environ.get("FLASK_ENV", "development").lower()
    return config_map.get(env, DevelopmentConfig)
