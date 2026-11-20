"""
app/models/audit.py
====================
Immutable audit-log model.

Every sensitive action (login, logout, upload, delete, permission change, …)
is recorded here.  Rows are never updated or deleted by the application;
only INSERTs are permitted through the helper function below.
"""

from datetime import datetime, timezone
from app.extensions import db


class AuditLog(db.Model):
    """Append-only audit trail for all security-relevant events."""

    __tablename__ = "audit_logs"

    id         = db.Column(db.Integer,  primary_key=True)
    user_id    = db.Column(db.Integer,  db.ForeignKey("users.id",
                           ondelete="SET NULL"), nullable=True)
    username   = db.Column(db.String(64),  nullable=True)   # snapshot at event time
    action     = db.Column(db.String(128), nullable=False)
    target     = db.Column(db.String(256), nullable=True)   # e.g. document UUID
    detail     = db.Column(db.String(512), nullable=True)
    ip_address = db.Column(db.String(45),  nullable=True)   # IPv4/IPv6
    user_agent = db.Column(db.String(512), nullable=True)
    timestamp  = db.Column(db.DateTime,    nullable=False,
                           default=lambda: datetime.now(timezone.utc), index=True)
    success    = db.Column(db.Boolean,     nullable=False, default=True)

    user = db.relationship("User", back_populates="audit_logs")

    def __repr__(self) -> str:
        return (
            f"<AuditLog id={self.id} action={self.action!r} "
            f"user_id={self.user_id} ts={self.timestamp}>"
        )


# ── Helper ────────────────────────────────────────────────────────────────────

def log_event(
    action: str,
    *,
    user=None,
    target: str | None = None,
    detail: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    success: bool = True,
) -> None:
    """
    Append a row to audit_logs.

    Call this inside any route that performs a security-relevant operation.
    It is intentionally fire-and-forget: errors are swallowed so that a
    logging failure never breaks the main request flow.
    """
    try:
        entry = AuditLog(
            user_id    = user.id       if user else None,
            username   = user.username if user else None,
            action     = action[:128],
            target     = (target[:256]       if target     else None),
            detail     = (detail[:512]       if detail     else None),
            ip_address = (ip_address[:45]    if ip_address else None),
            user_agent = (user_agent[:512]   if user_agent else None),
            success    = success,
        )
        db.session.add(entry)
        db.session.commit()
    except Exception:   # pragma: no cover
        db.session.rollback()
