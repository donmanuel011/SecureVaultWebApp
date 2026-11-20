"""
app/routes/main.py
==================
Landing page and generic error handlers.
"""

from flask import Blueprint, render_template, redirect, url_for
from flask_login import current_user

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(
            url_for("admin.dashboard") if current_user.is_admin
            else url_for("user.dashboard")
        )
    return render_template("index.html")


# ── Error handlers ────────────────────────────────────────────────────────────

@main_bp.app_errorhandler(400)
def bad_request(e):
    return render_template("errors/400.html"), 400


@main_bp.app_errorhandler(403)
def forbidden(e):
    return render_template("errors/403.html"), 403


@main_bp.app_errorhandler(404)
def not_found(e):
    return render_template("errors/404.html"), 404


@main_bp.app_errorhandler(413)
def request_entity_too_large(e):
    return render_template("errors/413.html"), 413


@main_bp.app_errorhandler(429)
def too_many_requests(e):
    return render_template("errors/429.html"), 429


@main_bp.app_errorhandler(500)
def internal_error(e):
    return render_template("errors/500.html"), 500
