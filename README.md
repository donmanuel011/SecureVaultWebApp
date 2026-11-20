# SecureVault – Secure Role-Based Document Management System

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Flask](https://img.shields.io/badge/framework-Flask%203.1-black.svg)](https://flask.palletsprojects.com/)
[![Tests](https://img.shields.io/badge/tests-38%20passed%20%7C%2082%25%20coverage-brightgreen.svg)]()
[![Security](https://img.shields.io/badge/security-OWASP%20ASVS%20Compliant-success.svg)]()

**SecureVault** is an intermediate-level, production-grade secure document management system built with Python Flask, SQLAlchemy, and Bootstrap 5. It enforces strict Role-Based Access Control (RBAC), end-to-end security validations, Argon2id password hashing, defense against OWASP Top 10 vulnerabilities, and comprehensive audit logging.

---

## Table of Contents
1. [Architecture & Project Structure](#architecture--project-structure)
2. [Security Features & Mitigations](#security-features--mitigations)
3. [Technology Stack](#technology-stack)
4. [Installation & Setup](#installation--setup)
5. [Running the Application](#running-the-application)
6. [Default Credentials](#default-credentials)
7. [Running the Test Suite](#running-the-test-suite)
8. [Vulnerability Assessment (OWASP ZAP & Burp Suite)](#vulnerability-assessment)

---

## Architecture & Project Structure

The project follows the Flask **Application Factory Pattern** with modular Blueprints:

```
secure-web-app/
├── app/
│   ├── __init__.py           # Application Factory, security headers & seed logic
│   ├── extensions.py         # Extension singletons (db, login, csrf, limiter, migrate)
│   ├── models/
│   │   ├── __init__.py       # Model exports
│   │   ├── user.py           # User model, Argon2 hashing, lockout logic
│   │   ├── document.py       # Document metadata & UUID storage mapping
│   │   └── audit.py          # Append-only audit logging system
│   ├── forms/
│   │   ├── __init__.py       # Form exports
│   │   ├── auth.py           # Registration, login, password change forms
│   │   └── document.py       # File upload & deletion forms (with CSRF)
│   ├── routes/
│   │   ├── __init__.py
│   │   ├── main.py           # Landing page & error handlers (400, 403, 404, 413, 429, 500)
│   │   ├── auth.py           # Authentication routes (login, register, logout, pw change)
│   │   ├── user.py           # User document operations (upload, view, download, delete)
│   │   └── admin.py          # Admin dashboard, user management, global document & log viewer
│   ├── static/
│   │   ├── css/main.css      # UI custom styling
│   │   └── js/main.js        # CSRF fetch handler, alert timers, DOM safeguards
│   ├── templates/
│   │   ├── base.html         # Base template with CSP-compliant CDN links & nav
│   │   ├── index.html        # Public homepage
│   │   ├── auth/             # Login, register, change password views
│   │   ├── user/             # User dashboard & file modals
│   │   ├── admin/            # Admin dashboard, users, docs, audit log views
│   │   └── errors/           # Custom error pages (400, 403, 404, 413, 429, 500)
│   └── utils/
│       ├── __init__.py
│       └── security.py       # Magic-byte file validation, UUID paths, traversal guards
├── tests/
│   ├── __init__.py
│   ├── conftest.py           # Pytest fixtures & in-memory test isolation
│   ├── test_auth.py          # Auth & brute force security tests
│   ├── test_documents.py     # Upload security, MIME validation & IDOR tests
│   ├── test_security_headers.py # HTTP security headers & RBAC tests
│   ├── test_admin.py         # Admin controls & authorization tests
│   └── test_user_flow.py     # End-to-end user document lifecycle tests
├── uploads/                  # Physical file store (UUID-named, outside web root)
├── logs/                     # Rotating application and security audit log files
├── .env.example              # Environment variables template
├── .env                      # Local environment configuration (git-ignored)
├── .gitignore                # Git ignore rules for keys, DBs, and uploads
├── config.py                 # Environment-specific configuration classes
├── pytest.ini                # Pytest configuration
├── requirements.txt          # Pinned Python package dependencies
├── run.py                    # Entry point script
├── SECURITY.md               # Detailed Security Architecture Document
└── TESTING_GUIDE.md          # Guide for Pytest, OWASP ZAP & Burp Suite
```

---

## Security Features & Mitigations

| Vulnerability / Threat | Protection Implemented in SecureVault |
| :--- | :--- |
| **SQL Injection (SQLi)** | 100% Parameterized queries via SQLAlchemy ORM; no raw SQL execution. |
| **Cross-Site Scripting (XSS)** | Jinja2 auto-escaping enabled; strict input regex (`_no_html` validator); CSP header. |
| **Cross-Site Request Forgery (CSRF)** | Global `Flask-WTF` CSRF protection on all mutating requests (`POST`/`DELETE`); secure forms. |
| **Broken Access Control & IDOR** | Session-bound owner verification (`doc.owner_id == current_user.id`) on all operations; `@admin_required` decorator for administrative endpoints. |
| **Brute-Force Attacks** | `Flask-Limiter` endpoint rate limits (e.g., 5/min on login) + progressive account lockout (5 failed attempts locks account for 15 minutes). |
| **Session Hijacking & Fixation** | `session.clear()` on login & password change; `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SAMESITE=Lax`, `login.session_protection = "strong"`. |
| **Path Traversal** | Files stored using randomized UUID4 filenames (`uuid.uuid4().hex`); absolute path resolution with sandbox boundary checking (`get_upload_path`). |
| **Malicious File Uploads** | Strict extension whitelist + magic-byte content validation (prevents executable renaming); uploads stored outside web root with no execute permissions. |
| **Information Disclosure** | Generic authentication error messages ("Invalid username or password"); custom error handlers for 400, 403, 404, 413, 429, 500; removal of `Server` header. |
| **HTTP Security Headers** | CSP, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`. |

---

## Technology Stack

- **Backend:** Python 3.11+ / Flask 3.1
- **Database:** SQLite (dev) / PostgreSQL-ready SQLAlchemy ORM
- **Authentication:** Flask-Login 0.6.3 with session protection
- **Cryptography:** Argon2id (`argon2-cffi`)
- **Forms & CSRF:** Flask-WTF 1.2.2 & WTForms 3.2.2
- **Rate Limiting:** Flask-Limiter 3.12 (in-memory / Redis backend support)
- **Frontend:** Bootstrap 5.3, Bootstrap Icons, HTML5, Vanilla JavaScript
- **Testing:** Pytest 8.3, Pytest-Flask, Pytest-Cov

---

## Installation & Setup

### 1. Prerequisites
- Python 3.11, 3.12, or 3.13 installed.
- Git (optional).

### 2. Clone or Navigate to Project
```bash
cd "secure web app"
```

### 3. Create a Virtual Environment (Recommended)
```bash
python -m venv venv

# On Windows (PowerShell):
.\venv\Scripts\Activate.ps1

# On Linux / macOS:
source venv/bin/activate
```

### 4. Install Dependencies
```bash
pip install -r requirements.txt
```

### 5. Configure Environment Variables
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
Generate a cryptographically secure key:
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```
Paste this value into `.env` for `SECRET_KEY`.

---

## Running the Application

### 1. First-Time Setup & Admin Seeding
On your first run, enable admin seeding in `.env`:
```ini
SEED_ADMIN=True
ADMIN_EMAIL=admin@securevault.local
ADMIN_PASSWORD=Admin@SecureV4ult!
```

### 2. Start the Server
```bash
python run.py
```
*The server will start at `http://127.0.0.1:5000/`.*

After verifying the admin account is created, set `SEED_ADMIN=False` in `.env` to prevent accidental seed attempts.

---

## Default Credentials

### Admin Account
- **Username:** `admin`
- **Email:** `admin@securevault.local`
- **Password:** `Admin@SecureV4ult!`
- **Access:** Full administrative dashboard, user suspension/deletion, role promotion, global document overview, audit log inspection.

### Regular User
- Click **Register** on the navigation bar to create a standard account.
- Passwords must be at least 12 characters and contain an uppercase letter, lowercase letter, number, and special symbol.

---

## Running the Test Suite

Run all functional, security, and access-control tests:
```bash
python -m pytest tests/ -v
```

Generate a test coverage report:
```bash
python -m pytest --cov=app --cov-report=term-missing tests/
```

**Results:**
- **38 automated tests executed**
- **100% pass rate**
- **Over 80% test coverage** across models, auth, user flows, admin dashboard, IDOR checks, and security headers.

---

## Vulnerability Assessment

Refer to [`TESTING_GUIDE.md`](TESTING_GUIDE.md) for detailed, step-by-step instructions on:
1. **OWASP ZAP Dynamic Analysis:** Running Automated, Baseline, and Active Vulnerability Scans against SecureVault.
2. **Burp Suite Community Edition:** Hands-on manual penetration testing checklists for IDOR, CSRF bypass, brute-force rate limit verification, and path traversal testing.
