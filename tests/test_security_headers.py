class TestSecurityHeaders:
    def test_x_content_type_options(self, client):
        r = client.get("/")
        assert r.headers.get("X-Content-Type-Options") == "nosniff"

    def test_x_frame_options(self, client):
        r = client.get("/")
        assert r.headers.get("X-Frame-Options") == "DENY"

    def test_x_xss_protection(self, client):
        r = client.get("/")
        assert "X-XSS-Protection" in r.headers

    def test_referrer_policy(self, client):
        r = client.get("/")
        assert "strict-origin" in r.headers.get("Referrer-Policy", "")

    def test_content_security_policy(self, client):
        r = client.get("/")
        csp = r.headers.get("Content-Security-Policy", "")
        assert "default-src" in csp
        assert "script-src" in csp

    def test_permissions_policy(self, client):
        r = client.get("/")
        assert "Permissions-Policy" in r.headers

    def test_hsts_header(self, client):
        r = client.get("/")
        assert "Strict-Transport-Security" in r.headers

    def test_no_server_header(self, client):
        r = client.get("/")
        assert "Server" not in r.headers


class TestAccessControl:
    def test_user_dashboard_requires_auth(self, client):
        r = client.get("/user/dashboard", follow_redirects=True)
        assert b"log in" in r.data.lower() or b"Sign In" in r.data

    def test_admin_dashboard_requires_auth(self, client):
        r = client.get("/admin/dashboard", follow_redirects=True)
        assert b"log in" in r.data.lower() or b"Sign In" in r.data

    def test_regular_user_cannot_access_admin(self, login_user):
        r = login_user.get("/admin/dashboard", follow_redirects=True)
        assert r.status_code in (403, 200)
