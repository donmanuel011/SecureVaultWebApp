"""
app/forms/document.py
======================
WTForms definitions for document management.
"""

from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired, FileAllowed
from wtforms import StringField, SubmitField
from wtforms.validators import Optional, Length
import re


def _no_html(form, field):
    if field.data and re.search(r"<[^>]+>", field.data):
        from wtforms.validators import ValidationError
        raise ValidationError("HTML tags are not allowed.")


ALLOWED = ["pdf", "txt", "doc", "docx", "xls", "xlsx",
           "png", "jpg", "jpeg", "gif", "csv"]


class DocumentUploadForm(FlaskForm):
    file = FileField(
        "File",
        validators=[
            FileRequired(message="Please select a file to upload."),
            FileAllowed(ALLOWED, message="File type not permitted."),
        ],
    )
    description = StringField(
        "Description (optional)",
        filters=[lambda x: x.strip() if x else x],
        validators=[
            Optional(),
            Length(max=500),
            _no_html,
        ],
    )
    submit = SubmitField("Upload Document")


class DocumentDeleteForm(FlaskForm):
    """Empty form used only for CSRF-token-bearing DELETE actions."""
    submit = SubmitField("Delete")
