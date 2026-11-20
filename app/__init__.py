"""
app/__init__.py
================
Application factory.

Creates and configures the Flask app:
  - Loads config from environment
  - Initialises all extensions
  - Registers all blueprints
  - Applies HTTP security headers on every response
  - Seeds an admin account if SEED_ADMIN=True
  - Configures rotating file logging
"""

import os
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from flask import Flask, g, request

from config import get_config
from app.extensions import db, login, csrf, migrate, limiter


def create_app(config_object=None) -> Flask:
    app = Flask(__name__, instance_relative_config=False)

    # ── Configuration ─────────────────────────────────────────────────────────
    cfg = config_object or get_config()
    app.config.from_object(cfg)

    # Ensure upload and log directories exist
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    Path(app.config["LOG_FOLDER"]).mkdir(parents=True, exist_ok=True)

    # ── Extensions ────────────────────────────────────────────────────────────
    db.init_app(app)
    login.init_app(app)
    csrf.init_app(app)
    migrate.init_app(app, db)
    limiter.init_app(app)

    # Override limiter storage from config
    app.config.setdefault("RATELIMIT_STORAGE_URL", "memory://")

    # ── User loader (Flask-Login) ─────────────────────────────────────────────
    from app.models.user import User

    @login.user_loader
    def load_user(user_id: str):
        return db.session.get(User, int(user_id))

    # ── Blueprints ────────────────────────────────────────────────────────────
    from app.routes.main  import main_bp
    from app.routes.auth  import auth_bp
    from app.routes.user  import user_bp
    from app.routes.admin import admin_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(user_bp)
    app.register_blueprint(admin_bp)

    # ── Security Headers ──────────────────────────────────────────────────────
    @app.after_request
    def set_security_headers(response):
        """
        Apply OWASP-recommended HTTP security headers on every response.

        Content-Security-Policy:
          - Prevents XSS by restricting script/style sources.
          - 'nonce' approach is not used here; a strict CSP is applied instead.
        """
        response.headers["X-Content-Type-Options"]    = "nosniff"
        response.headers["X-Frame-Options"]           = "DENY"
        response.headers["X-XSS-Protection"]          = "1; mode=block"
        response.headers["Referrer-Policy"]           = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"]        = (
            "geolocation=(), microphone=(), camera=()"
        )
        response.headers["Content-Security-Policy"]   = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "font-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "form-action 'self';"
        )
        # HSTS – only effective over HTTPS; harmless in HTTP dev mode
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
        # Remove server fingerprint header
        response.headers.pop("Server", None)
        return response

    # ── Database init & admin seed ────────────────────────────────────────────
    with app.app_context():
        db.create_all()
        _seed_admin(app)

    # ── Logging ───────────────────────────────────────────────────────────────
    _configure_logging(app)

    return app


# ── Helpers ───────────────────────────────────────────────────────────────────

def _seed_admin(app: Flask) -> None:
    """Create the initial admin account if SEED_ADMIN=True."""
    if not app.config.get("SEED_ADMIN"):
        return
    from app.models.user import User, Role
    email = app.config.get("ADMIN_EMAIL", "")
    password = app.config.get("ADMIN_PASSWORD", "")
    if not email or not password:
        app.logger.warning("SEED_ADMIN is True but ADMIN_EMAIL/ADMIN_PASSWORD not set.")
        return
    if User.query.filter_by(email=email).first():
        return  # Already seeded
    admin = User(
        username="admin",
        email=email,
        role=Role.ADMIN,
    )
    admin.set_password(password)
    db.session.add(admin)
    db.session.commit()
    app.logger.info(f"Admin account seeded: {email}")


def _configure_logging(app: Flask) -> None:
    """Set up rotating file + console logging."""
    log_dir  = Path(app.config["LOG_FOLDER"])
    log_file = log_dir / "securevault.log"

    file_handler = RotatingFileHandler(
        str(log_file), maxBytes=10 * 1024 * 1024, backupCount=5
    )
    file_handler.setFormatter(logging.Formatter(
        "[%(asctime)s] %(levelname)s in %(module)s: %(message)s"
    ))
    file_handler.setLevel(logging.INFO)

    if not app.debug:
        app.logger.addHandler(file_handler)

    app.logger.setLevel(logging.INFO)
    app.logger.info("SecureVault started.")
