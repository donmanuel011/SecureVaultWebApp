"""
tests/test_user_flow.py
========================
Tests covering change-password, document view/download/delete by owner,
and error pages (404, 403, etc.).
"""
import io
import pytest
from app.models.user import User, Role
from app.models.document import Document
from app.utils.security import secure_filename_uuid, get_upload_path
from pathlib import Path


class TestUserFlow:
    def test_user_change_password(self, login_user, db):
        r = login_user.post("/auth/change-password", data={
            "current_password": "TestPass!99x",
            "new_password": "NewSecretPass!1",
            "confirm_password": "NewSecretPass!1",
            "csrf_token": "dummy",
        }, follow_redirects=True)
        assert r.status_code == 200
        assert b"Password updated" in r.data or b"sign in" in r.data.lower()

    def test_user_view_and_delete_own_document(self, login_user, db, app, sample_pdf):
        # 1. Upload a document
        pdf_bytes = sample_pdf.read()
        r_up = login_user.post("/user/upload", data={
            "file": (io.BytesIO(pdf_bytes), "sample.pdf", "application/pdf"),
            "description": "My sample file",
            "csrf_token": "dummy",
        }, content_type="multipart/form-data", follow_redirects=True)
        assert r_up.status_code == 200

        doc = Document.query.filter_by(original_name="sample.pdf").first()
        assert doc is not None

        # 2. View inline
        r_view = login_user.get(f"/user/view/{doc.uuid}")
        assert r_view.status_code == 200
        assert r_view.content_type == "application/pdf"
        r_view.close()

        # 3. Download
        r_dl = login_user.get(f"/user/download/{doc.uuid}")
        assert r_dl.status_code == 200
        assert "attachment" in r_dl.headers.get("Content-Disposition", "")
        r_dl.close()

        # 4. Delete
        r_del = login_user.post(f"/user/delete/{doc.uuid}", data={
            "csrf_token": "dummy",
        }, follow_redirects=True)
        assert r_del.status_code == 200
        assert b"deleted" in r_del.data.lower()
        assert Document.query.filter_by(uuid=doc.uuid).first() is None

    def test_404_handler(self, client):
        r = client.get("/nonexistent-endpoint-404")
        assert r.status_code == 404
        assert b"404" in r.data
