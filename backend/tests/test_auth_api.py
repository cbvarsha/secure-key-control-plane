"""Exercise authentication through the HTTP API with an isolated database."""
import pytest
from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.models import User
from app.security.passwords import hash_password


@pytest.fixture
def client(db):
    password_hash = hash_password("portfolio-fixture-password")
    db.add_all([
        User(username="active", email="active@example.test", full_name="Active User",
             password_hash=password_hash, is_active=True),
        User(username="inactive", email="inactive@example.test", full_name="Inactive User",
             password_hash=password_hash, is_active=False),
    ])
    db.commit()

    def isolated_db():
        yield db

    app.dependency_overrides[get_db] = isolated_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(get_db)


def test_liveness_identifies_the_simulated_hsm(client):
    result = client.get("/health")
    assert result.status_code == 200
    assert result.json()["production_hsm_integration"] is False


def test_active_user_token_opens_own_profile(client):
    login = client.post("/api/v1/auth/login", json={
        "username": "active", "password": "portfolio-fixture-password",
    })
    assert login.status_code == 200
    token = login.json()["access_token"]
    profile = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert profile.status_code == 200
    assert profile.json()["username"] == "active"


def test_inactive_user_receives_no_token(client):
    result = client.post("/api/v1/auth/login", json={
        "username": "inactive", "password": "portfolio-fixture-password",
    })
    assert result.status_code == 401
    assert "access_token" not in result.json()
