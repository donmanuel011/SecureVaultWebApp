# SecureVault – Security Architecture & Threat Model

This document outlines the security architecture, cryptographic choices, defense-in-depth measures, and vulnerability mitigations implemented in **SecureVault**.

---

## 1. Authentication & Identity Management

### 1.1 Argon2id Password Hashing
SecureVault uses **Argon2id** (the hybrid version of Argon2 combining Argon2d and Argon2i) via the `argon2-cffi` library:
- **Algorithm:** Argon2id (RFC 9106)
- **Time Cost (`t`):** 3 iterations
- **Memory Cost (`m`):** 65,536 KiB (64 MiB)
- **Parallelism (`p`):** 4 threads
- **Hash Length:** 32 bytes
- **Salt Length:** 16 cryptographically random bytes

```python
_ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)
```

**Rehash Verification:**
On every successful authentication, `_ph.check_needs_rehash(stored_hash)` is invoked. If cryptographic parameters are updated in future releases, user hashes are automatically upgraded on their next login without requiring password resets.

### 1.2 Password Complexity Policy
Enforced at the WTForms layer (`app/forms/auth.py`):
- Minimum length: 12 characters (maximum 128 characters to mitigate hash-based DoS attacks).
- Requires at least one uppercase letter `[A-Z]`.
- Requires at least one lowercase letter `[a-z]`.
- Requires at least one numerical digit `[0-9]`.
- Requires at least one special symbol `[^A-Za-z0-9]`.

### 1.3 Account Lockout Protection (Brute-Force Defense)
To prevent online dictionary and credential-stuffing attacks:
- Failed consecutive login attempts are tracked per user (`failed_attempts` column in DB).
- Upon reaching `MAX_FAILED_ATTEMPTS = 5`, the account is locked for `LOCKOUT_MINUTES = 15`.
- Failed attempts are immediately reset to 0 upon successful authentication.
- Generic error messages: Authentication failure always returns `"Invalid username or password."` regardless of whether the username does not exist or the password was incorrect.

---

## 2. Session Security & Cookie Policies

### 2.1 Session Fixation Mitigation
Upon every successful login or password change, `session.clear()` is called immediately before creating the authenticated session with `login_user()`. This destroys any pre-authentication session tokens and issues a new session identifier.

### 2.2 Cookie Directives
The following cookie configuration is enforced in `config.py` and `app/__init__.py`:
- **`SESSION_COOKIE_HTTPONLY = True`**: Prevents client-side scripts from reading session cookies via `document.cookie`, mitigating XSS-based session hijacking.
- **`SESSION_COOKIE_SAMESITE = "Lax"`**: Restricts cookies to same-site contexts, preventing cross-site requests from sending session tokens on forged cross-origin forms.
- **`SESSION_COOKIE_SECURE = True` (Production)**: Enforces HTTPS transmission; cookies will never be sent over cleartext HTTP.
- **`PERMANENT_SESSION_LIFETIME = 1800`**: Sessions expire after 30 minutes of inactivity.
- **`login.session_protection = "strong"`**: Flask-Login continuously hashes the client's User-Agent and IP address; any discrepancy immediately invalidates the session.

---

## 3. Authorization & Broken Access Control (BAC / IDOR)

### 3.1 Role-Based Access Control (RBAC)
User roles are modeled using Python's `enum.Enum`:
- **`Role.USER`**: Can only view, upload, download, and delete their own documents.
- **`Role.ADMIN`**: Full administrative privileges: user activation/deactivation, role promotion/demotion, system-wide document management, and immutable audit log inspection.

Access to administrative routes is strictly gated by the `@admin_required` decorator:
```python
def admin_required(f):
    @wraps(f)
    @login_required
    def decorated(*args, **kwargs):
        if not current_user.is_admin:
            log_event("ADMIN_ACCESS_DENIED", user=current_user,
                      detail=request.path, ip_address=_ip(), success=False)
            abort(403)
        return f(*args, **kwargs)
    return decorated
```

### 3.2 IDOR Prevention on Document Endpoints
Every document operation (`download`, `view`, `delete`) checks document ownership:
```python
doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()
if doc.owner_id != current_user.id:
    log_event("DOWNLOAD_FORBIDDEN", user=current_user, target=doc_uuid, success=False)
    abort(403)
```
- Sequential database IDs (`doc.id`) are never exposed in user-facing URLs.
- Randomized UUID4 strings (`doc.uuid`) are used as external identifiers, preventing horizontal parameter tampering and document enumeration.

---

## 4. File Upload Security & Path Traversal

### 4.1 Storage Decoupling & UUID Naming
Uploaded files are never saved with their client-supplied filename.
1. The original filename is sanitized to remove path separators (`/`, `\`), null bytes (`\0`), and directory traversal sequences (`..`).
2. A random UUID4 is generated: `stored_name = f"{uuid.uuid4().hex}.{ext}"`.
3. The file is saved to the designated `uploads/` directory, completely outside the web root.

### 4.2 Path Traversal Guard
When resolving files on disk, `get_upload_path` verifies canonical path resolution:
```python
def get_upload_path(stored_name: str) -> Path:
    upload_folder = Path(current_app.config["UPLOAD_FOLDER"]).resolve()
    file_path = (upload_folder / stored_name).resolve()
    if not str(file_path).startswith(str(upload_folder)):
        raise ValueError("Path traversal attempt detected.")
    return file_path
```

### 4.3 Content-Type & Magic-Byte Sniffing
File extensions alone are never trusted. `validate_file_content()` sniffs the first 512 bytes of uploaded streams:
- **PDF:** Must begin with `%PDF` (`b"%PDF"`).
- **PNG:** Must match PNG magic bytes (`b"\x89PNG\r\n"`).
- **JPEG:** Must match JPEG SOI marker (`b"\xff\xd8\xff"`).
- **GIF:** Must match `GIF87a` or `GIF89a`.
- **Text/CSV:** Stream is validated for valid UTF-8 character encoding.
- **Office Docs:** Verified for ZIP archive headers (`b"PK\x03\x04"`).

Any file whose magic bytes do not match its claimed extension is rejected with an audit log entry.

---

## 5. Injection Defenses

### 5.1 SQL Injection (SQLi)
- All queries leverage SQLAlchemy's Object-Relational Mapper (ORM).
- Every query compiles to parameterized SQL statements with bound parameters (`?` in SQLite, `$1` in PostgreSQL).
- Raw SQL string formatting or concatenation is prohibited.

### 5.2 Cross-Site Scripting (XSS)
- **Template Auto-Escaping:** Jinja2 template auto-escaping is active across all templates.
- **Input Filtering:** Text input fields use `_no_html` WTForms validators to disallow `<script>`, `<iframe>`, and other HTML elements.
- **Content-Security-Policy (CSP):** Disallows execution of untrusted inline scripts and external object rendering.

### 5.3 Cross-Site Request Forgery (CSRF)
- `Flask-WTF` CSRF protection is initialized globally (`CSRFProtect(app)`).
- Every POST/PUT/DELETE form includes `{{ form.hidden_tag() }}`.
- JavaScript fetch calls automatically attach the `X-CSRFToken` header via `app/static/js/main.js`.

---

## 6. HTTP Security Headers

Every response is passed through `@app.after_request` which attaches OWASP-recommended HTTP headers:

```http
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-XSS-Protection: 1; mode=block
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: geolocation=(), microphone=(), camera=()
Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; font-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self';
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

The standard `Server` banner is removed to prevent reconnaissance of underlying server software and versions.

---

## 7. Audit Logging & Monitoring

Security-relevant events are written to the database `audit_logs` table via `log_event()`:
- `USER_REGISTERED`
- `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGOUT`
- `PASSWORD_CHANGED`, `PASSWORD_CHANGE_FAILED`
- `UPLOAD_SUCCESS`, `UPLOAD_REJECTED`
- `DOWNLOAD_SUCCESS`, `DOWNLOAD_FORBIDDEN`
- `DELETE_SUCCESS`, `DELETE_FORBIDDEN`
- `ADMIN_ACCESS_DENIED`, `ROLE_CHANGED`, `ACTIVATE_USER`, `DISABLE_USER`

Each log records the timestamp, user ID, actor username, IP address, user agent, target entity, detail message, and success/failure outcome. Logs are accessible in the Admin Dashboard at `/admin/audit-logs`.
