"""
tests/test_admin.py
===================
Functional and security tests for admin dashboard, role management, and user controls.
"""
import pytest
from app.models.user import User, Role
from app.models.document import Document
import uuid


class TestAdminFeatures:
    def test_admin_dashboard_loads(self, login_admin):
        r = login_admin.get("/admin/dashboard")
        assert r.status_code == 200
        assert b"Admin Dashboard" in r.data
        assert b"Total Users" in r.data

    def test_admin_user_list(self, login_admin):
        r = login_admin.get("/admin/users")
        assert r.status_code == 200
        assert b"User Management" in r.data

    def test_admin_audit_logs_loads(self, login_admin):
        r = login_admin.get("/admin/audit-logs")
        assert r.status_code == 200
        assert b"Audit Logs" in r.data

    def test_admin_toggle_user_active(self, login_admin, db):
        # Create a user to disable
        target = User(username="victim1", email="v1@t.com", role=Role.USER)
        target.set_password("TargetPass!123")
        db.session.add(target)
        db.session.commit()

        # Toggle active state
        r = login_admin.post(f"/admin/users/{target.id}/toggle-active", follow_redirects=True)
        assert r.status_code == 200
        assert b"disabled" in r.data.lower()

        # Check DB
        u = db.session.get(User, target.id)
        assert u.is_active is False

    def test_admin_cannot_toggle_self(self, login_admin, db):
        admin = User.query.filter_by(username="admin").first()
        r = login_admin.post(f"/admin/users/{admin.id}/toggle-active", follow_redirects=True)
        assert b"cannot disable your own account" in r.data.lower()
        assert admin.is_active is True

    def test_admin_toggle_user_role(self, login_admin, db):
        target = User(username="victim2", email="v2@t.com", role=Role.USER)
        target.set_password("TargetPass!123")
        db.session.add(target)
        db.session.commit()

        r = login_admin.post(f"/admin/users/{target.id}/toggle-role", follow_redirects=True)
        assert r.status_code == 200
        assert b"admin" in r.data.lower()

        u = db.session.get(User, target.id)
        assert u.role == Role.ADMIN

    def test_admin_delete_user(self, login_admin, db):
        target = User(username="victim3", email="v3@t.com", role=Role.USER)
        target.set_password("TargetPass!123")
        db.session.add(target)
        db.session.commit()

        r = login_admin.post(f"/admin/users/{target.id}/delete", follow_redirects=True)
        assert r.status_code == 200
        assert b"deleted" in r.data.lower()
        assert db.session.get(User, target.id) is None

    def test_admin_view_documents(self, login_admin, db):
        r = login_admin.get("/admin/documents")
        assert r.status_code == 200
        assert b"All Documents" in r.data
