"""
app/forms/auth.py
==================
WTForms definitions for authentication.

All string fields are stripped and length-capped to prevent oversized inputs.
CSRF protection is provided globally by Flask-WTF.
"""

from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField, SubmitField
from wtforms.validators import (
    DataRequired, Email, EqualTo, Length, Regexp, ValidationError
)
import re


# ── Validators ────────────────────────────────────────────────────────────────

def _no_html(form, field):
    """Reject any HTML tags to prevent stored XSS in text inputs."""
    if re.search(r"<[^>]+>", field.data or ""):
        raise ValidationError("HTML tags are not allowed.")


# ── Forms ─────────────────────────────────────────────────────────────────────

class RegistrationForm(FlaskForm):
    username = StringField(
        "Username",
        filters=[lambda x: x.strip() if x else x],
        validators=[
            DataRequired(),
            Length(min=3, max=64),
            Regexp(
                r"^[A-Za-z0-9_\-]+$",
                message="Username may only contain letters, numbers, hyphens and underscores.",
            ),
            _no_html,
        ],
    )
    email = StringField(
        "Email Address",
        filters=[lambda x: x.strip().lower() if x else x],
        validators=[
            DataRequired(),
            Email(message="Enter a valid email address."),
            Length(max=254),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(),
            Length(
                min=12, max=128,
                message="Password must be at least 12 characters long.",
            ),
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(),
            EqualTo("password", message="Passwords must match."),
        ],
    )
    submit = SubmitField("Create Account")

    def validate_password(self, field):
        """Enforce password complexity: uppercase, lowercase, digit, special char."""
        pw = field.data or ""
        errors = []
        if not re.search(r"[A-Z]", pw):
            errors.append("at least one uppercase letter")
        if not re.search(r"[a-z]", pw):
            errors.append("at least one lowercase letter")
        if not re.search(r"\d", pw):
            errors.append("at least one digit")
        if not re.search(r"[^A-Za-z0-9]", pw):
            errors.append("at least one special character")
        if errors:
            raise ValidationError(
                "Password must contain: " + ", ".join(errors) + "."
            )


class LoginForm(FlaskForm):
    username = StringField(
        "Username",
        filters=[lambda x: x.strip() if x else x],
        validators=[DataRequired(), Length(max=64), _no_html],
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(), Length(max=128)],
    )
    remember_me = BooleanField("Keep me signed in")
    submit = SubmitField("Sign In")


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField(
        "Current Password",
        validators=[DataRequired(), Length(max=128)],
    )
    new_password = PasswordField(
        "New Password",
        validators=[
            DataRequired(),
            Length(min=12, max=128),
        ],
    )
    confirm_password = PasswordField(
        "Confirm New Password",
        validators=[
            DataRequired(),
            EqualTo("new_password", message="Passwords must match."),
        ],
    )
    submit = SubmitField("Update Password")

    def validate_new_password(self, field):
        pw = field.data or ""
        errors = []
        if not re.search(r"[A-Z]", pw):
            errors.append("uppercase letter")
        if not re.search(r"[a-z]", pw):
            errors.append("lowercase letter")
        if not re.search(r"\d", pw):
            errors.append("digit")
        if not re.search(r"[^A-Za-z0-9]", pw):
            errors.append("special character")
        if errors:
            raise ValidationError(
                "New password must contain: " + ", ".join(errors) + "."
            )
