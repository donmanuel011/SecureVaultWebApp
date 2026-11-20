"""
app/extensions.py
==================
Instantiate all Flask extensions here (without the app object).
Import them from this module everywhere else to avoid circular imports.
"""

from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_migrate import Migrate

db       = SQLAlchemy()
login    = LoginManager()
csrf     = CSRFProtect()
migrate  = Migrate()
limiter  = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
)

# LoginManager settings
login.login_view     = "auth.login"       # redirect here if @login_required fails
login.login_message  = "Please log in to access this page."
login.login_message_category = "warning"
login.session_protection = "strong"       # detects session hijacking
