"""
app/utils/security.py
======================
Reusable security helpers used across the application.
"""

import os
import re
import uuid
import io
import mimetypes
from pathlib import Path
from flask import current_app


# ── Allowed MIME types mapped from extensions ─────────────────────────────────
EXTENSION_MIME_MAP = {
    "pdf":  "application/pdf",
    "txt":  "text/plain",
    "doc":  "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xls":  "application/vnd.ms-excel",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "png":  "image/png",
    "jpg":  "image/jpeg",
    "jpeg": "image/jpeg",
    "gif":  "image/gif",
    "csv":  "text/csv",
}

# Magic-byte signatures for image types (imghdr-based validation)
IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif"}


def allowed_file(filename: str) -> bool:
    """Return True only if the file has an allowed extension."""
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in current_app.config.get("ALLOWED_EXTENSIONS", set())


def secure_filename_uuid(original_filename: str) -> tuple[str, str]:
    """
    Return (safe_original_name, stored_name) where stored_name is a UUID-based
    filename with the original extension – prevents path traversal and name guessing.

    Security:
    - Strips path separators and null bytes from the original name.
    - Uses UUID4 for the stored filename so it cannot be guessed.
    """
    # Sanitise original name: strip dangerous chars, keep only safe set
    safe = re.sub(r"[^\w.\- ]", "_", original_filename)
    safe = safe.strip(". ").replace("..", "_")[:255] or "unnamed"

    ext = ""
    if "." in safe:
        ext = safe.rsplit(".", 1)[1].lower()
        if ext not in current_app.config.get("ALLOWED_EXTENSIONS", set()):
            ext = "bin"

    stored = f"{uuid.uuid4().hex}.{ext}" if ext else uuid.uuid4().hex
    return safe, stored


def validate_file_content(file_stream, extension: str) -> tuple[bool, str]:
    """
    Perform magic-byte validation on the file stream.
    Returns (valid: bool, detected_mime: str).

    This prevents an attacker from renaming a PHP/EXE to .pdf and uploading it.
    """
    # Read first 512 bytes for sniffing; then rewind
    header = file_stream.read(512)
    file_stream.seek(0)

    # Minimal magic-byte checks
    signatures = {
        b"%PDF":           "application/pdf",
        b"\x89PNG\r\n":   "image/png",
        b"\xff\xd8\xff":  "image/jpeg",
        b"GIF87a":        "image/gif",
        b"GIF89a":        "image/gif",
        b"PK\x03\x04":   "application/zip",  # docx/xlsx are ZIP-based
    }

    detected = "application/octet-stream"
    for sig, mime in signatures.items():
        if header.startswith(sig):
            detected = mime
            break

    expected_mime = EXTENSION_MIME_MAP.get(extension, "")

    # For office docs (docx, xlsx) stored as ZIP – allow application/zip
    office_extensions = {"docx", "xlsx"}
    if extension in office_extensions and detected == "application/zip":
        return True, detected

    # For text types – any non-binary content is acceptable
    text_extensions = {"txt", "csv"}
    if extension in text_extensions:
        try:
            header.decode("utf-8")
            return True, "text/plain"
        except UnicodeDecodeError:
            return False, detected

    # For images – use magic-byte checks directly (imghdr removed in Python 3.13)
    if extension in IMAGE_EXTENSIONS:
        IMAGE_SIGS = {
            b"\x89PNG\r\n": "png",
            b"\xff\xd8\xff": "jpeg",
            b"GIF87a": "gif",
            b"GIF89a": "gif",
        }
        img_type = None
        for sig, itype in IMAGE_SIGS.items():
            if header.startswith(sig):
                img_type = itype
                break
        if img_type:
            return True, f"image/{img_type}"
        return False, detected

    # PDF must start with %PDF
    if extension == "pdf" and detected == "application/pdf":
        return True, detected

    # Fallback: if detected matches expected, approve
    if expected_mime and detected == expected_mime:
        return True, detected

    return False, detected


def get_upload_path(stored_name: str) -> Path:
    """Return the absolute Path for a stored file."""
    upload_folder = Path(current_app.config["UPLOAD_FOLDER"]).resolve()
    file_path = (upload_folder / stored_name).resolve()

    # Path traversal guard
    if not str(file_path).startswith(str(upload_folder)):
        raise ValueError("Path traversal attempt detected.")

    return file_path
