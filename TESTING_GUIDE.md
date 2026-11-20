# SecureVault – Testing & Vulnerability Assessment Guide

This guide details the three layers of testing for **SecureVault**:
1. **Automated Unit & Integration Testing (Pytest)**
2. **Dynamic Vulnerability Assessment (OWASP ZAP)**
3. **Manual Penetration Testing (Burp Suite Community Edition)**

---

## 1. Automated Testing with Pytest

### Running Tests
Execute the entire test suite from the project root:
```bash
python -m pytest tests/ -v
```

### Running Coverage Analysis
```bash
python -m pytest --cov=app --cov-report=term-missing tests/
```

### Test Suite Structure
| Test File | Test Areas Covered |
| :--- | :--- |
| `tests/test_auth.py` | Registration validation, weak password rejection, username sanitization, generic login error messages, brute-force account lockout. |
| `tests/test_documents.py` | Valid PDF uploads, unauthenticated upload blocking, extension blacklisting (`.php`, `.exe`), IDOR download & delete prevention. |
| `tests/test_security_headers.py` | Presence and correctness of all 8 HTTP security headers, RBAC access denial on `/admin/*` endpoints. |
| `tests/test_admin.py` | Admin dashboard accessibility, user activation toggling, role promotion/demotion, admin-only deletion, self-action prevention. |
| `tests/test_user_flow.py` | Password change lifecycle, inline viewing vs attachment downloads, user document deletion, custom 404 handler. |

---

## 2. Dynamic Vulnerability Assessment with OWASP ZAP

[OWASP Zed Attack Proxy (ZAP)](https://www.zaproxy.org/) is an open-source web application security scanner.

### Step 1: Start SecureVault
In your terminal:
```bash
python run.py
```
Ensure SecureVault is listening at `http://localhost:5000`.

### Step 2: Configure OWASP ZAP
1. Open OWASP ZAP.
2. Select **Automated Scan**.
3. In **URL to test**, enter:
   ```
   http://127.0.0.1:5000/
   ```
4. Choose **Traditional Spider** and click **Attack**.

### Step 3: Authenticated Scanning in ZAP
To scan protected routes (`/user/dashboard`, `/admin/dashboard`):
1. Under **Contexts** in the left tree, create a new context `SecureVault`.
2. Set **Include in Context**: `http://127.0.0.1:5000.*`.
3. Under **Authentication**:
   - Method: **Form-based Authentication**.
   - Login URL: `http://127.0.0.1:5000/auth/login`.
   - Login Request POST Data: `username={%username%}&password={%password%}&csrf_token={%token%}`.
4. Under **Users**, add `admin` (`Admin@SecureV4ult!`) and `testuser` credentials.
5. Right-click the Context -> **Active Scan as User**.

### Expected ZAP Scan Results & Verification
- **High Alerts:** 0
- **Medium Alerts:** 0
- **Low / Informational:** Only expected notices (e.g., modern CSP configurations, cookies set to SameSite=Lax).
- **Anti-CSRF Tokens:** ZAP detects tokens matching `csrf_token` on all form submissions.
- **SQLi / XSS:** 0 vulnerabilities detected.

---

## 3. Manual Penetration Testing with Burp Suite

### Setup Proxy
1. Launch **Burp Suite Community Edition**.
2. Navigate to **Proxy -> Intercept** and ensure intercept is off.
3. Open the built-in browser via **Proxy -> Open Browser**, or configure your system proxy to `127.0.0.1:8080`.
4. Browse to `http://127.0.0.1:5000/`.

---

### Test Case 1: Insecure Direct Object Reference (IDOR)
**Objective:** Verify that User A cannot download or delete User B's documents.

1. In Burp's browser, sign in as `testuser1`.
2. Upload a test file (e.g., `user1_private.pdf`). Note its UUID from the view/download link:
   ```
   GET /user/download/3c4155a0-97eb-44c5-84dc-f8c6eb5da28d
   ```
3. Open a private/incognito window or separate browser session, and sign in as `testuser2`.
4. Send the download request for `testuser1`'s document UUID:
   ```http
   GET /user/download/3c4155a0-97eb-44c5-84dc-f8c6eb5da28d HTTP/1.1
   Host: 127.0.0.1:5000
   Cookie: sv_session=<testuser2_session_cookie>
   ```
5. **Expected Result:**
   - Server returns **`403 Forbidden`**.
   - An audit log entry `DOWNLOAD_FORBIDDEN` is generated with `testuser2`'s IP and username.

---

### Test Case 2: Cross-Site Request Forgery (CSRF)
**Objective:** Confirm that state-changing actions require a valid CSRF token.

1. Intercept a legitimate document deletion request:
   ```http
   POST /user/delete/3c4155a0-97eb-44c5-84dc-f8c6eb5da28d HTTP/1.1
   Host: 127.0.0.1:5000
   Content-Type: application/x-www-form-urlencoded

   csrf_token=valid_token_here
   ```
2. Send to **Repeater** (`Ctrl + R`).
3. Modify the request:
   - Scenario A: Remove the `csrf_token` parameter completely.
   - Scenario B: Change `csrf_token` to an arbitrary string (`csrf_token=attacker_forged_token`).
4. Click **Send**.
5. **Expected Result:**
   - Server returns **`400 Bad Request`** with custom 400 error page.
   - The deletion is blocked; document remains in database.

---

### Test Case 3: Path Traversal in Document Retrieval
**Objective:** Attempt directory traversal attacks using relative paths.

1. In Burp Repeater, issue:
   ```http
   GET /user/download/..%2f..%2f..%2f..%2fwindows%2fwin.ini HTTP/1.1
   Host: 127.0.0.1:5000
   ```
2. **Expected Result:**
   - Werkzeug / Flask routing returns **`404 Not Found`** or **`400 Bad Request`**.
   - `get_upload_path()` detects any path escaping `uploads/` and halts execution.

---

### Test Case 4: File Upload Extension & Magic-Byte Bypass
**Objective:** Verify that disguised executable files cannot be uploaded.

1. Create a PHP web shell disguised as a PNG:
   ```bash
   echo "<?php phpinfo(); ?>" > shell.png
   ```
2. Intercept the upload request in Burp:
   ```http
   POST /user/upload HTTP/1.1
   Host: 127.0.0.1:5000
   Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryX

   ------WebKitFormBoundaryX
   Content-Disposition: form-data; name="file"; filename="shell.png"
   Content-Type: image/png

   <?php phpinfo(); ?>
   ------WebKitFormBoundaryX--
   ```
3. Send the request.
4. **Expected Result:**
   - Server analyzes magic bytes, detects that `<?php` does not match PNG headers (`\x89PNG\r\n`), and returns:
     `"File content does not match its extension. Upload rejected."`
   - File is discarded; audit log records `UPLOAD_REJECTED`.

---

### Test Case 5: Rate Limiting & Brute-Force Lockout
**Objective:** Verify rate-limiting on login endpoint.

1. Intercept `POST /auth/login` in Burp.
2. Send to **Intruder** (`Ctrl + I`).
3. Set password payload to a wordlist of 10 items.
4. Launch attack.
5. **Expected Result:**
   - Requests 1 to 5: Return `200 OK` (with `"Invalid username or password."`).
   - Request 6+: Returns **`429 Too Many Requests`** with custom 429 page.
   - Subsequent valid login attempts return `"Account temporarily locked. Please try again later."`
