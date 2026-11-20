import pytest


class TestRegistration:
    def test_register_page_loads(self, client):
        r = client.get("/auth/register")
        assert r.status_code == 200
        assert b"Create Account" in r.data

    def test_successful_registration(self, register_user):
        r = register_user(username="newuser1", email="newuser1@test.com")
        assert r.status_code == 200
        assert b"Account created" in r.data

    def test_duplicate_username_rejected(self, client):
        for un in ["dupuser"]:
            client.post("/auth/register", data={
                "username": un, "email": f"{un}1@t.com",
                "password": "GoodPass!123", "confirm_password": "GoodPass!123",
                "csrf_token": "dummy",
            })
        r = client.post("/auth/register", data={
            "username": "dupuser", "email": "dupuser2@t.com",
            "password": "GoodPass!123", "confirm_password": "GoodPass!123",
            "csrf_token": "dummy",
        }, follow_redirects=True)
        assert b"taken" in r.data or b"exists" in r.data

    def test_weak_password_rejected(self, client):
        r = client.post("/auth/register", data={
            "username": "weakpwuser", "email": "weak@test.com",
            "password": "password", "confirm_password": "password",
            "csrf_token": "dummy",
        }, follow_redirects=True)
        assert b"Password" in r.data

    def test_xss_in_username_rejected(self, client):
        r = client.post("/auth/register", data={
            "username": "<script>alert(1)</script>",
            "email": "xss@test.com",
            "password": "GoodPass!123",
            "confirm_password": "GoodPass!123",
            "csrf_token": "dummy",
        }, follow_redirects=True)
        assert b"<script>alert(1)</script>" not in r.data


class TestLogin:
    def test_login_page_loads(self, client):
        r = client.get("/auth/login")
        assert r.status_code == 200

    def test_wrong_password_gives_generic_error(self, client):
        client.post("/auth/register", data={
            "username": "logintest", "email": "logintest@t.com",
            "password": "GoodPass!123", "confirm_password": "GoodPass!123",
            "csrf_token": "dummy",
        })
        r = client.post("/auth/login", data={
            "username": "logintest", "password": "WrongPass!999",
            "csrf_token": "dummy",
        }, follow_redirects=True)
        assert b"Invalid username or password" in r.data

    def test_nonexistent_user_gives_generic_error(self, client):
        r = client.post("/auth/login", data={
            "username": "ghost999", "password": "GhostPass!123",
            "csrf_token": "dummy",
        }, follow_redirects=True)
        assert b"Invalid username or password" in r.data

    def test_successful_login_redirects_to_dashboard(self, login_user):
        r = login_user.get("/user/dashboard")
        assert r.status_code == 200


class TestBruteForce:
    def test_account_lockout_after_failures(self, client):
        client.post("/auth/register", data={
            "username": "lockme99", "email": "lockme99@t.com",
            "password": "TestPass!99x", "confirm_password": "TestPass!99x",
            "csrf_token": "dummy",
        })
        for _ in range(6):
            client.post("/auth/login", data={
                "username": "lockme99", "password": "WrongPass!123",
                "csrf_token": "dummy",
            })
        r = client.post("/auth/login", data={
            "username": "lockme99", "password": "TestPass!99x",
            "csrf_token": "dummy",
        }, follow_redirects=True)
        assert b"locked" in r.data.lower() or b"Invalid" in r.data
