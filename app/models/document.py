"""
app/models/document.py
=======================
Document model for secure file storage metadata.

Security notes:
- Only the metadata (original name, stored name, MIME type, size) is kept in
  the DB.  The actual file is stored under UPLOAD_FOLDER using a UUID-based
  filename to prevent path traversal and file-name enumeration.
- Access is enforced at the route level (owner or admin).
"""

import uuid
from datetime import datetime, timezone
from app.extensions import db


class Document(db.Model):
    """Metadata record for every uploaded file."""

    __tablename__ = "documents"

    id            = db.Column(db.Integer,    primary_key=True)
    # UUID-based filename to prevent guessing / IDOR via sequential IDs alone
    uuid          = db.Column(db.String(36), unique=True, nullable=False,
                              default=lambda: str(uuid.uuid4()), index=True)
    original_name = db.Column(db.String(255), nullable=False)
    stored_name   = db.Column(db.String(255), nullable=False, unique=True)
    mime_type     = db.Column(db.String(128), nullable=False)
    file_size     = db.Column(db.Integer,     nullable=False)  # bytes
    description   = db.Column(db.String(500), nullable=True)
    uploaded_at   = db.Column(db.DateTime,    nullable=False,
                              default=lambda: datetime.now(timezone.utc))
    owner_id      = db.Column(db.Integer, db.ForeignKey("users.id",
                              ondelete="CASCADE"), nullable=False)

    owner = db.relationship("User", back_populates="documents")

    @property
    def size_human(self) -> str:
        """Return file size in a human-readable format."""
        for unit in ("B", "KB", "MB", "GB"):
            if self.file_size < 1024:
                return f"{self.file_size:.1f} {unit}"
            self.file_size /= 1024
        return f"{self.file_size:.1f} TB"

    def __repr__(self) -> str:
        return (
            f"<Document id={self.id} name={self.original_name!r} "
            f"owner_id={self.owner_id}>"
        )
