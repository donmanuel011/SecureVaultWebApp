"""
app/routes/auth.py
==================
Authentication blueprint: register, login, logout, change-password.

Security implementations:
- Argon2id password hashing (via User model)
- CSRF protection on all forms (Flask-WTF global)
- Rate limiting on login endpoint (Flask-Limiter)
- Account lockout after repeated failures
- Session regeneration after login to prevent session fixation
- Constant-time-safe error messages (never reveal whether user/pw is wrong)
- Audit logging of every auth event
"""

from flask import (
    Blueprint, render_template, redirect, url_for,
    flash, request, session, current_app
)
from flask_login import login_user, logout_user, login_required, current_user
from app.extensions import db, limiter
from app.models.user import User, Role
from app.models.audit import log_event
from app.forms.auth import RegistrationForm, LoginForm, ChangePasswordForm

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


def _client_ip() -> str:
    return request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")


def _user_agent() -> str:
    return request.user_agent.string[:512]


# ── Register ──────────────────────────────────────────────────────────────────

@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("user.dashboard"))

    form = RegistrationForm()
    if form.validate_on_submit():
        # Check uniqueness
        if User.query.filter_by(username=form.username.data).first():
            flash("That username is already taken.", "danger")
            return render_template("auth/register.html", form=form)
        if User.query.filter_by(email=form.email.data).first():
            flash("An account with that email already exists.", "danger")
            return render_template("auth/register.html", form=form)

        user = User(
            username=form.username.data,
            email=form.email.data,
            role=Role.USER,
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        log_event("USER_REGISTERED", user=user,
                  ip_address=_client_ip(), user_agent=_user_agent())
        flash("Account created! Please sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form)


# ── Login ─────────────────────────────────────────────────────────────────────

@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", error_message="Too many login attempts. Try again later.")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("user.dashboard"))

    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()

        # Generic failure message – never reveal which field was wrong
        FAIL_MSG = "Invalid username or password."

        if user is None:
            log_event("LOGIN_FAILED", detail="Unknown username",
                      ip_address=_client_ip(), user_agent=_user_agent(),
                      success=False)
            flash(FAIL_MSG, "danger")
            return render_template("auth/login.html", form=form)

        if not user.is_active:
            log_event("LOGIN_FAILED", user=user, detail="Account disabled",
                      ip_address=_client_ip(), user_agent=_user_agent(),
                      success=False)
            flash(FAIL_MSG, "danger")
            return render_template("auth/login.html", form=form)

        if user.is_locked():
            log_event("LOGIN_FAILED", user=user, detail="Account locked",
                      ip_address=_client_ip(), user_agent=_user_agent(),
                      success=False)
            flash("Account temporarily locked. Please try again later.", "danger")
            return render_template("auth/login.html", form=form)

        if not user.check_password(form.password.data):
            user.record_failed_login()
            log_event("LOGIN_FAILED", user=user, detail="Bad password",
                      ip_address=_client_ip(), user_agent=_user_agent(),
                      success=False)
            flash(FAIL_MSG, "danger")
            return render_template("auth/login.html", form=form)

        # ── Successful login ──────────────────────────────────────────────────
        # Regenerate session to prevent session fixation
        session.clear()
        user.reset_failed_logins()
        login_user(user, remember=form.remember_me.data)
        log_event("LOGIN_SUCCESS", user=user,
                  ip_address=_client_ip(), user_agent=_user_agent())

        # Safe redirect: only allow relative next URLs
        next_page = request.args.get("next", "")
        if next_page and next_page.startswith("/") and not next_page.startswith("//"):
            return redirect(next_page)
        return redirect(
            url_for("admin.dashboard") if user.is_admin else url_for("user.dashboard")
        )

    return render_template("auth/login.html", form=form)


# ── Logout ────────────────────────────────────────────────────────────────────

@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    log_event("LOGOUT", user=current_user,
              ip_address=_client_ip(), user_agent=_user_agent())
    logout_user()
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


# ── Change Password ───────────────────────────────────────────────────────────

@auth_bp.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not current_user.check_password(form.current_password.data):
            log_event("PASSWORD_CHANGE_FAILED", user=current_user,
                      detail="Wrong current password",
                      ip_address=_client_ip(), user_agent=_user_agent(),
                      success=False)
            flash("Current password is incorrect.", "danger")
            return render_template("auth/change_password.html", form=form)

        current_user.set_password(form.new_password.data)
        db.session.commit()
        log_event("PASSWORD_CHANGED", user=current_user,
                  ip_address=_client_ip(), user_agent=_user_agent())
        # Invalidate session so user must re-authenticate
        logout_user()
        session.clear()
        flash("Password updated. Please sign in with your new password.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/change_password.html", form=form)
