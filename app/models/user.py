"""
app/models/user.py
==================
User model with Argon2 password hashing, role-based access control,
and account lockout protection against brute-force attacks.
"""

import enum
from datetime import datetime, timezone
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from app.extensions import db

# Argon2 hasher – RFC-recommended parameters
_ph = PasswordHasher(
    time_cost=3,       # iterations
    memory_cost=65536, # 64 MB
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


class Role(str, enum.Enum):
    ADMIN = "admin"
    USER  = "user"


class User(db.Model):
    """
    Represents an application user.

    Security notes:
    - Passwords are hashed with Argon2id before storage.
    - Account locks after MAX_FAILED_ATTEMPTS consecutive bad passwords.
    - is_active allows soft-disable without deleting data.
    """

    __tablename__ = "users"

    id               = db.Column(db.Integer, primary_key=True)
    username         = db.Column(db.String(64),  unique=True, nullable=False, index=True)
    email            = db.Column(db.String(254),  unique=True, nullable=False, index=True)
    password_hash    = db.Column(db.String(512),  nullable=False)
    role             = db.Column(db.Enum(Role),   nullable=False, default=Role.USER)
    is_active        = db.Column(db.Boolean,      nullable=False, default=True)
    failed_attempts  = db.Column(db.Integer,      nullable=False, default=0)
    locked_until     = db.Column(db.DateTime,     nullable=True)
    created_at       = db.Column(db.DateTime,     nullable=False,
                                 default=lambda: datetime.now(timezone.utc))
    last_login       = db.Column(db.DateTime,     nullable=True)

    # Relationships
    documents = db.relationship("Document", back_populates="owner",
                                lazy="dynamic", cascade="all, delete-orphan")
    audit_logs = db.relationship("AuditLog", back_populates="user",
                                 lazy="dynamic", cascade="all, delete-orphan")

    # ── Flask-Login interface ──────────────────────────────────────────────────
    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def is_anonymous(self) -> bool:
        return False

    def get_id(self) -> str:
        return str(self.id)

    # ── Password helpers ──────────────────────────────────────────────────────
    def set_password(self, plaintext: str) -> None:
        """Hash the password with Argon2id and store it."""
        self.password_hash = _ph.hash(plaintext)

    def check_password(self, plaintext: str) -> bool:
        """
        Verify plaintext against the stored Argon2id hash.
        Returns True on match; also rehashes if parameters changed.
        """
        try:
            _ph.verify(self.password_hash, plaintext)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
        # Rehash if Argon2 parameters have been updated
        if _ph.check_needs_rehash(self.password_hash):
            self.password_hash = _ph.hash(plaintext)
            db.session.commit()
        return True

    # ── Account lockout ───────────────────────────────────────────────────────
    def is_locked(self) -> bool:
        """Return True if the account is currently locked out."""
        if self.locked_until is None:
            return False
        now = datetime.now(timezone.utc)
        # Make locked_until timezone-aware if stored naively
        lu = self.locked_until
        if lu.tzinfo is None:
            lu = lu.replace(tzinfo=timezone.utc)
        return lu > now

    def record_failed_login(self) -> None:
        """Increment failed attempts and lock if threshold exceeded."""
        self.failed_attempts += 1
        if self.failed_attempts >= MAX_FAILED_ATTEMPTS:
            from datetime import timedelta
            self.locked_until = datetime.now(timezone.utc) + timedelta(
                minutes=LOCKOUT_MINUTES
            )
        db.session.commit()

    def reset_failed_logins(self) -> None:
        """Clear lockout state after a successful login."""
        self.failed_attempts = 0
        self.locked_until = None
        self.last_login = datetime.now(timezone.utc)
        db.session.commit()

    # ── Role helpers ──────────────────────────────────────────────────────────
    @property
    def is_admin(self) -> bool:
        return self.role == Role.ADMIN

    # ── Repr ──────────────────────────────────────────────────────────────────
    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username!r} role={self.role}>"
