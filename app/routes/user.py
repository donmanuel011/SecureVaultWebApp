"""
app/routes/user.py
==================
Regular-user blueprint: personal dashboard, document upload/download/delete.

Security:
- @login_required on every route
- IDOR prevention: document ownership verified before every action
- Path traversal guard via get_upload_path()
- File content validated beyond extension check
- Audit logging of every document action
"""

import os
from pathlib import Path
from flask import (
    Blueprint, render_template, redirect, url_for, flash,
    request, send_file, abort, current_app
)
from flask_login import login_required, current_user
from app.extensions import db, limiter
from app.models.document import Document
from app.models.audit import log_event
from app.forms.document import DocumentUploadForm, DocumentDeleteForm
from app.utils.security import (
    allowed_file, secure_filename_uuid, validate_file_content, get_upload_path
)

user_bp = Blueprint("user", __name__, url_prefix="/user")


def _client_ip() -> str:
    return request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")


def _ua() -> str:
    return request.user_agent.string[:512]


# ── Dashboard ─────────────────────────────────────────────────────────────────

@user_bp.route("/dashboard")
@login_required
def dashboard():
    documents = (
        Document.query
        .filter_by(owner_id=current_user.id)
        .order_by(Document.uploaded_at.desc())
        .all()
    )
    upload_form   = DocumentUploadForm()
    delete_form   = DocumentDeleteForm()
    return render_template(
        "user/dashboard.html",
        documents=documents,
        upload_form=upload_form,
        delete_form=delete_form,
    )


# ── Upload ────────────────────────────────────────────────────────────────────

@user_bp.route("/upload", methods=["POST"])
@login_required
@limiter.limit("50 per hour")
def upload():
    form = DocumentUploadForm()
    if not form.validate_on_submit():
        if form.errors:
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f"{error}", "danger")
        else:
            flash("Invalid upload request. Please select a valid file to upload.", "danger")
        return redirect(url_for("user.dashboard"))

    file = form.file.data
    original_name = file.filename

    # 1. Extension check
    if not allowed_file(original_name):
        flash("File type not permitted.", "danger")
        log_event("UPLOAD_REJECTED", user=current_user,
                  detail=f"Bad extension: {original_name}",
                  ip_address=_client_ip(), success=False)
        return redirect(url_for("user.dashboard"))

    ext = original_name.rsplit(".", 1)[1].lower() if "." in original_name else ""

    # 2. Magic-byte / content validation
    valid, detected_mime = validate_file_content(file.stream, ext)
    if not valid:
        flash("File content does not match its extension. Upload rejected.", "danger")
        log_event("UPLOAD_REJECTED", user=current_user,
                  detail=f"Magic-byte mismatch: ext={ext} detected={detected_mime}",
                  ip_address=_client_ip(), success=False)
        return redirect(url_for("user.dashboard"))

    # 3. Secure filename generation
    safe_original, stored_name = secure_filename_uuid(original_name)

    # 4. Save to upload folder
    upload_folder = Path(current_app.config["UPLOAD_FOLDER"]).resolve()
    upload_folder.mkdir(parents=True, exist_ok=True)
    dest = upload_folder / stored_name
    file.stream.seek(0)
    file.save(str(dest))

    # 5. Record file size
    file_size = dest.stat().st_size

    # 6. Persist metadata
    doc = Document(
        original_name=safe_original,
        stored_name=stored_name,
        mime_type=detected_mime,
        file_size=file_size,
        description=form.description.data or "",
        owner_id=current_user.id,
    )
    db.session.add(doc)
    db.session.commit()

    log_event("UPLOAD_SUCCESS", user=current_user, target=doc.uuid,
              detail=safe_original, ip_address=_client_ip())
    flash(f'"{safe_original}" uploaded successfully.', "success")
    return redirect(url_for("user.dashboard"))


# ── Download ──────────────────────────────────────────────────────────────────

@user_bp.route("/download/<doc_uuid>")
@login_required
def download(doc_uuid: str):
    # IDOR check: only owner may download
    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()
    if doc.owner_id != current_user.id:
        log_event("DOWNLOAD_FORBIDDEN", user=current_user, target=doc_uuid,
                  ip_address=_client_ip(), success=False)
        abort(403)

    try:
        file_path = get_upload_path(doc.stored_name)
    except ValueError:
        abort(400)

    if not file_path.exists():
        flash("File not found on server.", "danger")
        return redirect(url_for("user.dashboard"))

    log_event("DOWNLOAD_SUCCESS", user=current_user, target=doc_uuid,
              detail=doc.original_name, ip_address=_client_ip())
    return send_file(
        str(file_path),
        as_attachment=True,
        download_name=doc.original_name,
        mimetype=doc.mime_type,
    )


# ── View (inline) ─────────────────────────────────────────────────────────────

@user_bp.route("/view/<doc_uuid>")
@login_required
def view(doc_uuid: str):
    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()
    if doc.owner_id != current_user.id:
        abort(403)

    try:
        file_path = get_upload_path(doc.stored_name)
    except ValueError:
        abort(400)

    if not file_path.exists():
        abort(404)

    # Only allow safe MIME types for inline viewing
    INLINE_SAFE = {"application/pdf", "image/png", "image/jpeg", "image/gif", "text/plain"}
    as_attachment = doc.mime_type not in INLINE_SAFE

    log_event("VIEW_DOCUMENT", user=current_user, target=doc_uuid,
              detail=doc.original_name, ip_address=_client_ip())
    return send_file(
        str(file_path),
        as_attachment=as_attachment,
        download_name=doc.original_name,
        mimetype=doc.mime_type,
    )


# ── Delete ────────────────────────────────────────────────────────────────────

@user_bp.route("/delete/<doc_uuid>", methods=["POST"])
@login_required
def delete(doc_uuid: str):
    form = DocumentDeleteForm()
    if not form.validate_on_submit():
        flash("Invalid request.", "danger")
        return redirect(url_for("user.dashboard"))

    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()
    if doc.owner_id != current_user.id:
        log_event("DELETE_FORBIDDEN", user=current_user, target=doc_uuid,
                  ip_address=_client_ip(), success=False)
        abort(403)

    # Remove physical file
    try:
        file_path = get_upload_path(doc.stored_name)
        if file_path.exists():
            file_path.unlink()
    except (ValueError, PermissionError, OSError):
        pass

    db.session.delete(doc)
    db.session.commit()
    log_event("DELETE_SUCCESS", user=current_user, target=doc_uuid,
              detail=doc.original_name, ip_address=_client_ip())
    flash(f'"{doc.original_name}" deleted.', "success")
    return redirect(url_for("user.dashboard"))
