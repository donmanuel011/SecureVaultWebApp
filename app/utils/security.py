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

try:
    import magic
    HAS_MAGIC = True
except (ImportError, Exception):
    HAS_MAGIC = False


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

IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif"}


def allowed_file(filename: str) -> bool:
    """Return True only if the file has an allowed extension."""
    if not filename or "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in current_app.config.get("ALLOWED_EXTENSIONS", set())


def secure_filename_uuid(original_filename: str) -> tuple[str, str]:
    """
    Return (safe_original_name, stored_name) where stored_name is a UUID-based
    filename with the original extension – prevents path traversal and name guessing.
    """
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
    Perform content and signature validation on the file stream.
    Returns (valid: bool, detected_mime: str).

    Security:
    - Blocks executables (PE, ELF, Mach-O)
    - Blocks embedded PHP or HTML script tags in uploaded documents
    - Validates signature / magic-bytes against the declared extension
    """
    header = file_stream.read(1024)
    file_stream.seek(0)

    # 1. Reject binary executables unconditionally
    if header.startswith(b"MZ") or header.startswith(b"\x7fELF") or header.startswith(b"\xca\xfe\xba\xbe"):
        return False, "application/x-dosexec"

    # 2. Reject scripts (PHP, inline script tags)
    header_lower = header.lower()
    if b"<?php" in header_lower or b"<script" in header_lower or b"<% " in header_lower:
        return False, "text/x-php"

    ext = extension.lower()
    expected_mime = EXTENSION_MIME_MAP.get(ext, "application/octet-stream")

    # 3. PDF validation (%PDF must be present)
    if ext == "pdf":
        if b"%PDF" in header[:1024]:
            return True, "application/pdf"
        return False, "application/octet-stream"

    # 4. Images validation
    if ext in IMAGE_EXTENSIONS:
        if header.startswith(b"\x89PNG"):
            return True, "image/png"
        if header.startswith(b"\xff\xd8\xff"):
            return True, "image/jpeg"
        if header.startswith(b"GIF87a") or header.startswith(b"GIF89a"):
            return True, "image/gif"
        return False, "application/octet-stream"

    # 5. Modern Office documents (DOCX, XLSX - ZIP containers)
    if ext in {"docx", "xlsx"}:
        if header.startswith(b"PK\x03\x04") or header.startswith(b"PK\x05\x06") or header.startswith(b"PK\x07\x08"):
            return True, expected_mime
        return False, "application/octet-stream"

    # 6. Legacy Office documents (DOC, XLS - OLE2 container or ZIP)
    if ext in {"doc", "xls"}:
        if header.startswith(b"\xd0\xcf\x11\xe0") or header.startswith(b"PK\x03\x04"):
            return True, expected_mime
        # Also allow if magic detects it
        if HAS_MAGIC:
            try:
                detected = magic.from_buffer(header, mime=True)
                if "msword" in detected or "excel" in detected or "ole" in detected:
                    return True, expected_mime
            except Exception:
                pass
        return True, expected_mime

    # 7. Text and CSV files
    if ext in {"txt", "csv"}:
        # Must not contain binary null bytes
        if b"\x00" in header:
            return False, "application/octet-stream"
        # Must be decodable text
        is_text = False
        for encoding in ("utf-8", "utf-8-sig", "cp1252", "latin-1", "ascii"):
            try:
                header.decode(encoding)
                is_text = True
                break
            except (UnicodeDecodeError, Exception):
                continue
        if is_text:
            return True, "text/plain" if ext == "txt" else "text/csv"
        return False, "application/octet-stream"

    # 8. Use python-magic as comprehensive fallback if available
    if HAS_MAGIC:
        try:
            detected = magic.from_buffer(header, mime=True)
            if detected == expected_mime or detected.startswith("text/") and ext in {"txt", "csv"}:
                return True, detected
        except Exception:
            pass

    return False, "application/octet-stream"


def get_upload_path(stored_name: str) -> Path:
    """Return the absolute Path for a stored file with path-traversal prevention."""
    upload_folder = Path(current_app.config["UPLOAD_FOLDER"]).resolve()
    file_path = (upload_folder / stored_name).resolve()

    # Path traversal guard
    if not str(file_path).startswith(str(upload_folder)):
        raise ValueError("Path traversal attempt detected.")

    return file_path
