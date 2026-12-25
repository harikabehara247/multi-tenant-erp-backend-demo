"""Input validation, password hashing and configuration safety checks."""

import pytest
from pydantic import ValidationError

from app.config import Settings
from app.security import hash_password, verify_password


@pytest.mark.parametrize(
    "bad",
    [
        {"total_amount": "-1.00"},
        {"currency": "usd"},
        {"status": "paid"},
        {"po_number": ""},
        {"id": 123},
        {"created_by_user_id": 999},
    ],
)
def test_invalid_or_protected_fields_on_create_are_rejected(client, tenant_a, new_order_body, bad):
    response = client.post(
        "/purchase-orders", headers=tenant_a.headers, json={**new_order_body, **bad}
    )
    assert response.status_code == 422


@pytest.mark.parametrize("field", ["id", "po_number", "created_by_user_id", "created_at"])
def test_protected_fields_cannot_be_changed_by_update(client, tenant_a, field):
    response = client.patch(
        f"/purchase-orders/{tenant_a.order_ids[0]}", headers=tenant_a.headers, json={field: "x"}
    )
    assert response.status_code == 422


def test_sql_like_input_is_stored_as_plain_text(client, tenant_a, new_order_body):
    """ORM queries bind values as parameters, so this is just a supplier name."""
    nasty = "x'; DROP TABLE purchase_orders; --"
    created = client.post(
        "/purchase-orders",
        headers=tenant_a.headers,
        json={**new_order_body, "supplier_name": nasty},
    )
    assert created.status_code == 201
    assert created.json()["supplier_name"] == nasty
    assert client.get("/purchase-orders", headers=tenant_a.headers).status_code == 200


def test_list_pagination_limits(client, tenant_a):
    page = client.get("/purchase-orders?limit=1&offset=1", headers=tenant_a.headers).json()
    assert len(page["items"]) == 1 and page["total"] == len(tenant_a.order_ids)
    assert client.get("/purchase-orders?limit=1000", headers=tenant_a.headers).status_code == 422


def test_password_hashing_round_trip():
    stored = hash_password("s3cret-pass")
    assert stored != "s3cret-pass" and stored.startswith("scrypt$")
    assert verify_password("s3cret-pass", stored)
    assert not verify_password("wrong", stored)
    assert not verify_password("s3cret-pass", "not-a-valid-hash")
    assert hash_password("same") != hash_password("same")  # random salt


def test_settings_require_jwt_secret(monkeypatch):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_settings_reject_short_secret():
    with pytest.raises(ValidationError):
        Settings(jwt_secret="too-short", _env_file=None)


@pytest.mark.parametrize("algorithm", ["none", "RS256"])
def test_settings_reject_unsupported_algorithm(algorithm):
    with pytest.raises(ValidationError):
        Settings(jwt_secret="x" * 40, jwt_algorithm=algorithm, _env_file=None)


def test_settings_read_secret_from_environment(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "e" * 40)
    settings = Settings(_env_file=None)
    assert settings.jwt_secret.get_secret_value() == "e" * 40
    assert "e" * 40 not in repr(settings)  # SecretStr hides it from logs


@pytest.mark.parametrize("field", ["supplier_name", "total_amount", "currency", "status"])
def test_required_fields_cannot_be_set_to_null(client, tenant_a, field):
    response = client.patch(
        f"/purchase-orders/{tenant_a.order_ids[0]}", headers=tenant_a.headers, json={field: None}
    )
    assert response.status_code == 422


def test_nullable_notes_can_be_cleared(client, tenant_a):
    response = client.patch(
        f"/purchase-orders/{tenant_a.order_ids[0]}", headers=tenant_a.headers, json={"notes": None}
    )
    assert response.status_code == 200
    assert response.json()["notes"] is None
