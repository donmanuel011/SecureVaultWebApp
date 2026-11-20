import io
import pytest
from app import create_app
from app.extensions import db as _db
from config import TestingConfig


@pytest.fixture(scope="session")
def app():
    application = create_app(TestingConfig)
    yield application


@pytest.fixture(autouse=True)
def clean_db(app):
    """Ensure a pristine database for every test."""
    with app.app_context():
        _db.session.remove()
        _db.drop_all()
        _db.create_all()
        yield
        _db.session.remove()


@pytest.fixture(scope="function")
def client(app):
    with app.test_client() as c:
        if hasattr(c, "cookie_jar") and c.cookie_jar is not None:
            c.cookie_jar.clear()
        yield c


@pytest.fixture(scope="function")
def db(app):
    yield _db
    _db.session.rollback()


@pytest.fixture
def register_user(client):
    def _do(username="testuser", email="test@test.com", password="TestPass!99x"):
        return client.post("/auth/register", data={
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": password,
            "csrf_token": "dummy",
        }, follow_redirects=True)
    return _do


@pytest.fixture
def register_admin(client, db):
    from app.models.user import User, Role
    admin = User(username="admin", email="admin@admin.com", role=Role.ADMIN)
    admin.set_password("AdminPass!123")
    db.session.add(admin)
    db.session.commit()
    return admin


@pytest.fixture
def login_user(client, register_user):
    register_user()
    client.post("/auth/login", data={
        "username": "testuser",
        "password": "TestPass!99x",
        "csrf_token": "dummy",
    }, follow_redirects=True)
    return client


@pytest.fixture
def login_admin(client, register_admin):
    client.post("/auth/login", data={
        "username": "admin",
        "password": "AdminPass!123",
        "csrf_token": "dummy",
    }, follow_redirects=True)
    return client


@pytest.fixture
def sample_pdf():
    return io.BytesIO(
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\n0 2\ntrailer\n<</Size 2>>\nstartxref\n9\n%%EOF"
    )


@pytest.fixture
def sample_png():
    return io.BytesIO(bytes([
        0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,
        0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52,
        0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,
        0x08,0x02,0x00,0x00,0x00,0x90,0x77,0x53,
        0xDE,0x00,0x00,0x00,0x0C,0x49,0x44,0x41,
        0x54,0x08,0xD7,0x63,0xF8,0xCF,0xC0,0x00,
        0x00,0x00,0x02,0x00,0x01,0xE2,0x21,0xBC,
        0x33,0x00,0x00,0x00,0x00,0x49,0x45,0x4E,
        0x44,0xAE,0x42,0x60,0x82,
    ]))
