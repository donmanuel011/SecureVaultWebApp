import io
import uuid
import pytest


def _upload(client, file_bytes, filename, mime, description="test doc"):
    return client.post("/user/upload", data={
        "file": (io.BytesIO(file_bytes), filename, mime),
        "description": description,
        "csrf_token": "dummy",
    }, content_type="multipart/form-data", follow_redirects=True)


class TestDocumentUpload:
    def test_upload_valid_pdf(self, login_user, sample_pdf):
        content = sample_pdf.read()
        r = _upload(login_user, content, "test.pdf", "application/pdf")
        assert r.status_code == 200

    def test_upload_requires_login(self, client):
        pdf = b"%PDF-1.4\nminimal"
        r = client.post("/user/upload", data={
            "file": (io.BytesIO(pdf), "test.pdf", "application/pdf"),
            "csrf_token": "dummy",
        }, content_type="multipart/form-data", follow_redirects=True)
        assert b"log in" in r.data.lower() or b"Sign In" in r.data

    def test_upload_blocked_extension(self, login_user):
        php = b"<?php system($_GET['cmd']); ?>"
        r = _upload(login_user, php, "shell.php", "text/plain")
        assert b"not permitted" in r.data or b"rejected" in r.data or b"File type" in r.data

    def test_upload_blocked_exe(self, login_user):
        exe = b"MZ" + b"\x00" * 100
        r = _upload(login_user, exe, "malware.exe", "application/octet-stream")
        assert b"not permitted" in r.data or b"rejected" in r.data


class TestIDORPrevention:
    def test_user_cannot_download_other_users_file(self, app, db, sample_pdf):
        from app.models.user import User, Role
        from app.models.document import Document

        user_a = User(username="usera_idor", email="usera_idor@t.com", role=Role.USER)
        user_a.set_password("UserAPass!1x")
        db.session.add(user_a)
        db.session.commit()

        doc_uuid = str(uuid.uuid4())
        doc = Document(
            uuid=doc_uuid,
            original_name="secret.pdf",
            stored_name=uuid.uuid4().hex + ".pdf",
            mime_type="application/pdf",
            file_size=100,
            owner_id=user_a.id,
        )
        db.session.add(doc)
        db.session.commit()

        user_b = User(username="userb_idor", email="userb_idor@t.com", role=Role.USER)
        user_b.set_password("UserBPass!1x")
        db.session.add(user_b)
        db.session.commit()

        with app.test_client() as c:
            c.post("/auth/login", data={
                "username": "userb_idor", "password": "UserBPass!1x", "csrf_token": "dummy",
            })
            r = c.get(f"/user/download/{doc_uuid}")
            assert r.status_code == 403

    def test_user_cannot_delete_other_users_file(self, app, db):
        from app.models.user import User, Role
        from app.models.document import Document

        owner = User(username="owner_del", email="owner_del@t.com", role=Role.USER)
        owner.set_password("OwnerPass!1x")
        db.session.add(owner)
        db.session.commit()

        doc_uuid = str(uuid.uuid4())
        doc = Document(
            uuid=doc_uuid,
            original_name="owned.pdf",
            stored_name=uuid.uuid4().hex + ".pdf",
            mime_type="application/pdf",
            file_size=50,
            owner_id=owner.id,
        )
        db.session.add(doc)
        db.session.commit()

        attacker = User(username="attacker_del", email="atk_del@t.com", role=Role.USER)
        attacker.set_password("AtkPass!1x")
        db.session.add(attacker)
        db.session.commit()

        with app.test_client() as c:
            c.post("/auth/login", data={
                "username": "attacker_del", "password": "AtkPass!1x", "csrf_token": "dummy",
            })
            r = c.post(f"/user/delete/{doc_uuid}", data={"csrf_token": "dummy"})
            assert r.status_code == 403
