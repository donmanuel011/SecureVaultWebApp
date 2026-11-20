# app/forms/__init__.py
from .auth import RegistrationForm, LoginForm, ChangePasswordForm
from .document import DocumentUploadForm, DocumentDeleteForm

__all__ = [
    "RegistrationForm", "LoginForm", "ChangePasswordForm",
    "DocumentUploadForm", "DocumentDeleteForm",
]
