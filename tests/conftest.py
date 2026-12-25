"""Shared fixtures: a fresh in-memory database with two fictional tenants per test."""

import secrets
from dataclasses import dataclass
from decimal import Decimal

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.models import PurchaseOrder, Tenant, User
from app.security import hash_password

TEST_PASSWORD = "correct-horse-battery-staple"


@dataclass
class TenantFixture:
    tenant_id: int
    user_id: int
    email: str
    token: str
    order_ids: list[int]

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


@pytest.fixture
def settings() -> Settings:
    # A random secret per test run: no secret is stored in the repository.
    return Settings(
        jwt_secret=secrets.token_urlsafe(48),
        database_url="sqlite://",
        _env_file=None,
    )


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:  # "with" runs startup, which creates tables
        yield test_client


@pytest.fixture
def db(app, client):
    session = app.state.session_factory()
    yield session
    session.close()


def _make_tenant(db, name, email, orders) -> tuple[int, int, list[int]]:
    tenant = Tenant(name=name)
    db.add(tenant)
    db.flush()
    user = User(
        tenant_id=tenant.id,
        email=email,
        full_name=email.split("@")[0].title(),
        password_hash=hash_password(TEST_PASSWORD),
    )
    db.add(user)
    db.flush()
    pos = [
        PurchaseOrder(
            tenant_id=tenant.id,
            po_number=number,
            supplier_name=supplier,
            total_amount=Decimal(amount),
            created_by_user_id=user.id,
        )
        for number, supplier, amount in orders
    ]
    db.add_all(pos)
    db.commit()
    return tenant.id, user.id, [po.id for po in pos]


def _login(client, email) -> str:
    response = client.post("/auth/token", json={"email": email, "password": TEST_PASSWORD})
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


@pytest.fixture
def tenant_a(client, db) -> TenantFixture:
    tenant_id, user_id, order_ids = _make_tenant(
        db,
        "Tenant A - Harbor Lane Supplies (fictional)",
        "alice@tenant-a.example",
        [
            ("PO-A-0001", "Fictional Paper Mill", "1250.00"),
            ("PO-A-0002", "Imaginary Packaging Co", "480.50"),
        ],
    )
    return TenantFixture(
        tenant_id,
        user_id,
        "alice@tenant-a.example",
        _login(client, "alice@tenant-a.example"),
        order_ids,
    )


@pytest.fixture
def tenant_b(client, db) -> TenantFixture:
    tenant_id, user_id, order_ids = _make_tenant(
        db,
        "Tenant B - Cedar Point Traders (fictional)",
        "bob@tenant-b.example",
        [("PO-B-0001", "Made-up Metals Ltd", "9900.00")],
    )
    return TenantFixture(
        tenant_id,
        user_id,
        "bob@tenant-b.example",
        _login(client, "bob@tenant-b.example"),
        order_ids,
    )


@pytest.fixture
def new_order_body() -> dict:
    return {
        "po_number": "PO-NEW-0001",
        "supplier_name": "Hypothetical Hardware",
        "total_amount": "315.75",
        "currency": "USD",
    }
