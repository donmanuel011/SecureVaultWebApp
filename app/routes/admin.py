"""
app/routes/admin.py
====================
Admin-only blueprint: admin dashboard, user management, audit log viewer,
and cross-user document management.

Security:
- Decorator `admin_required` enforces Role.ADMIN on every route.
- All document access goes through ownership-safe queries.
- Audit logging on destructive actions.
"""

from functools import wraps
from flask import (
    Blueprint, render_template, redirect, url_for,
    flash, request, abort, send_file
)
from flask_login import login_required, current_user
from sqlalchemy import func
from app.extensions import db
from app.models.user import User, Role
from app.models.document import Document
from app.models.audit import AuditLog, log_event
from app.forms.document import DocumentDeleteForm, DocumentUploadForm

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


def _ip() -> str:
    return request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")


# ── Authorization decorator ───────────────────────────────────────────────────

def admin_required(f):
    """Restrict route to authenticated Admin users only."""
    @wraps(f)
    @login_required
    def decorated(*args, **kwargs):
        if not current_user.is_admin:
            log_event("ADMIN_ACCESS_DENIED", user=current_user,
                      detail=request.path, ip_address=_ip(), success=False)
            abort(403)
        return f(*args, **kwargs)
    return decorated


# ── Dashboard ─────────────────────────────────────────────────────────────────

@admin_bp.route("/dashboard")
@admin_required
def dashboard():
    total_users  = User.query.count()
    total_docs   = Document.query.count()
    recent_logs  = (AuditLog.query
                   .order_by(AuditLog.timestamp.desc())
                   .limit(20).all())
    users        = User.query.order_by(User.created_at.desc()).all()
    return render_template(
        "admin/dashboard.html",
        total_users=total_users,
        total_docs=total_docs,
        recent_logs=recent_logs,
        users=users,
    )


# ── User Management ───────────────────────────────────────────────────────────

@admin_bp.route("/users")
@admin_required
def users():
    all_users = User.query.order_by(User.created_at.desc()).all()
    return render_template("admin/users.html", users=all_users)


@admin_bp.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@admin_required
def toggle_user_active(user_id: int):
    """Enable / disable a user account (soft-ban)."""
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("You cannot disable your own account.", "warning")
        return redirect(url_for("admin.users"))
    user.is_active = not user.is_active
    db.session.commit()
    action = "ACTIVATE_USER" if user.is_active else "DISABLE_USER"
    log_event(action, user=current_user, target=str(user_id),
              detail=user.username, ip_address=_ip())
    flash(
        f'User "{user.username}" has been '
        f'{"activated" if user.is_active else "disabled"}.',
        "success",
    )
    return redirect(url_for("admin.users"))


@admin_bp.route("/users/<int:user_id>/toggle-role", methods=["POST"])
@admin_required
def toggle_user_role(user_id: int):
    """Promote User → Admin or demote Admin → User."""
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("You cannot change your own role.", "warning")
        return redirect(url_for("admin.users"))
    user.role = Role.USER if user.is_admin else Role.ADMIN
    db.session.commit()
    log_event("ROLE_CHANGED", user=current_user, target=str(user_id),
              detail=f"{user.username} → {user.role.value}", ip_address=_ip())
    flash(f'"{user.username}" is now a {user.role.value}.', "success")
    return redirect(url_for("admin.users"))


@admin_bp.route("/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id: int):
    """Hard-delete a user and all their documents."""
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("You cannot delete your own account.", "warning")
        return redirect(url_for("admin.users"))

    # Remove physical files
    from pathlib import Path
    from flask import current_app
    from app.utils.security import get_upload_path
    for doc in user.documents:
        try:
            fp = get_upload_path(doc.stored_name)
            if fp.exists():
                fp.unlink()
        except Exception:
            pass

    log_event("DELETE_USER", user=current_user, target=str(user_id),
              detail=user.username, ip_address=_ip())
    db.session.delete(user)
    db.session.commit()
    flash(f'User "{user.username}" deleted.', "success")
    return redirect(url_for("admin.users"))


# ── Document Management ───────────────────────────────────────────────────────

@admin_bp.route("/documents")
@admin_required
def documents():
    all_docs = (Document.query
                .join(User, Document.owner_id == User.id)
                .order_by(Document.uploaded_at.desc())
                .all())
    delete_form = DocumentDeleteForm()
    upload_form = DocumentUploadForm()
    return render_template("admin/documents.html", documents=all_docs,
                           delete_form=delete_form, upload_form=upload_form)


@admin_bp.route("/documents/<doc_uuid>/delete", methods=["POST"])
@admin_required
def delete_document(doc_uuid: str):
    form = DocumentDeleteForm()
    if not form.validate_on_submit():
        flash("Invalid request.", "danger")
        return redirect(url_for("admin.documents"))

    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()
    from app.utils.security import get_upload_path
    try:
        fp = get_upload_path(doc.stored_name)
        if fp.exists():
            fp.unlink()
    except (ValueError, PermissionError, OSError):
        pass

    db.session.delete(doc)
    db.session.commit()
    log_event("ADMIN_DELETE_DOCUMENT", user=current_user, target=doc_uuid,
              detail=doc.original_name, ip_address=_ip())
    flash(f'Document "{doc.original_name}" deleted.', "success")
    return redirect(url_for("admin.documents"))


@admin_bp.route("/documents/<doc_uuid>/download")
@admin_required
def download_document(doc_uuid: str):
    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()
    from app.utils.security import get_upload_path
    try:
        fp = get_upload_path(doc.stored_name)
    except ValueError:
        abort(400)
    if not fp.exists():
        abort(404)
    log_event("ADMIN_DOWNLOAD_DOCUMENT", user=current_user, target=doc_uuid,
              detail=doc.original_name, ip_address=_ip())
    return send_file(str(fp), as_attachment=True,
                     download_name=doc.original_name, mimetype=doc.mime_type)


# ── Audit Logs ────────────────────────────────────────────────────────────────

@admin_bp.route("/audit-logs")
@admin_required
def audit_logs():
    page = request.args.get("page", 1, type=int)
    per_page = 50
    logs = (AuditLog.query
            .order_by(AuditLog.timestamp.desc())
            .paginate(page=page, per_page=per_page, error_out=False))
    return render_template("admin/audit_logs.html", logs=logs)
