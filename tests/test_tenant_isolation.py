"""Mandatory tenant-isolation tests (requirements 1-5, 8 and 9 in the README)."""

from datetime import UTC, datetime, timedelta

import jwt
import pytest

from app.models import PurchaseOrder, User


def ids(response) -> set[int]:
    return {item["id"] for item in response.json()["items"]}


# --- Requirement 1 and 2: each tenant can access its own orders -----------------------


@pytest.mark.parametrize("who", ["tenant_a", "tenant_b"])
def test_req1_req2_tenant_lists_its_own_orders(request, client, who):
    tenant = request.getfixturevalue(who)
    request.getfixturevalue("tenant_b" if who == "tenant_a" else "tenant_a")  # other tenant exists

    response = client.get("/purchase-orders", headers=tenant.headers)

    assert response.status_code == 200
    assert ids(response) == set(tenant.order_ids)
    assert response.json()["total"] == len(tenant.order_ids)
    assert {item["tenant_id"] for item in response.json()["items"]} == {tenant.tenant_id}


@pytest.mark.parametrize("who", ["tenant_a", "tenant_b"])
def test_req1_req2_tenant_reads_its_own_order_by_id(request, client, who):
    tenant = request.getfixturevalue(who)

    for po_id in tenant.order_ids:
        response = client.get(f"/purchase-orders/{po_id}", headers=tenant.headers)
        assert response.status_code == 200
        assert response.json()["id"] == po_id
        assert response.json()["tenant_id"] == tenant.tenant_id


def test_req1_tenant_a_can_update_and_delete_its_own_order(client, tenant_a):
    po_id = tenant_a.order_ids[0]

    updated = client.patch(
        f"/purchase-orders/{po_id}",
        headers=tenant_a.headers,
        json={"status": "approved", "total_amount": "1300.00"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "approved"
    assert updated.json()["total_amount"] == "1300.00"

    deleted = client.delete(f"/purchase-orders/{po_id}", headers=tenant_a.headers)
    assert deleted.status_code == 204
    assert client.get(f"/purchase-orders/{po_id}", headers=tenant_a.headers).status_code == 404


# --- Requirement 3 and 4: no tenant can read the other's orders -----------------------


@pytest.mark.parametrize("reader,owner", [("tenant_a", "tenant_b"), ("tenant_b", "tenant_a")])
def test_req3_req4_cannot_read_other_tenants_order(request, client, reader, owner):
    reader_t = request.getfixturevalue(reader)
    owner_t = request.getfixturevalue(owner)

    for po_id in owner_t.order_ids:
        response = client.get(f"/purchase-orders/{po_id}", headers=reader_t.headers)
        assert response.status_code == 404
        assert response.json() == {"detail": "Purchase order not found"}

    listed = client.get("/purchase-orders", headers=reader_t.headers)
    assert ids(listed).isdisjoint(owner_t.order_ids)


def test_req3_other_tenants_order_looks_exactly_like_a_missing_one(client, tenant_a, tenant_b):
    """No information leak: a foreign id and a non-existent id give the same answer."""
    foreign = client.get(f"/purchase-orders/{tenant_b.order_ids[0]}", headers=tenant_a.headers)
    missing = client.get("/purchase-orders/999999", headers=tenant_a.headers)
    assert (foreign.status_code, foreign.json()) == (missing.status_code, missing.json())


# --- Requirement 5: cross-tenant updates and deletions are rejected -------------------


@pytest.mark.parametrize("attacker,victim", [("tenant_a", "tenant_b"), ("tenant_b", "tenant_a")])
def test_req5_cross_tenant_update_is_rejected(request, client, attacker, victim):
    attacker_t = request.getfixturevalue(attacker)
    victim_t = request.getfixturevalue(victim)
    po_id = victim_t.order_ids[0]
    before = client.get(f"/purchase-orders/{po_id}", headers=victim_t.headers).json()

    response = client.patch(
        f"/purchase-orders/{po_id}",
        headers=attacker_t.headers,
        json={"supplier_name": "Hijacked", "total_amount": "0.00"},
    )

    assert response.status_code == 404
    after = client.get(f"/purchase-orders/{po_id}", headers=victim_t.headers).json()
    assert after == before  # nothing changed


@pytest.mark.parametrize("attacker,victim", [("tenant_a", "tenant_b"), ("tenant_b", "tenant_a")])
def test_req5_cross_tenant_delete_is_rejected(request, client, attacker, victim):
    attacker_t = request.getfixturevalue(attacker)
    victim_t = request.getfixturevalue(victim)
    po_id = victim_t.order_ids[0]

    response = client.delete(f"/purchase-orders/{po_id}", headers=attacker_t.headers)

    assert response.status_code == 404
    assert client.get(f"/purchase-orders/{po_id}", headers=victim_t.headers).status_code == 200


# --- Requirement 8: supplying a different tenant id cannot bypass the checks ----------


def test_req8_tenant_id_in_create_body_is_rejected(client, db, tenant_a, tenant_b, new_order_body):
    body = {**new_order_body, "tenant_id": tenant_b.tenant_id}

    response = client.post("/purchase-orders", headers=tenant_a.headers, json=body)

    assert response.status_code == 422
    assert db.query(PurchaseOrder).filter_by(po_number=body["po_number"]).count() == 0


def test_req8_tenant_id_in_update_body_is_rejected(client, tenant_a, tenant_b):
    po_id = tenant_a.order_ids[0]

    response = client.patch(
        f"/purchase-orders/{po_id}",
        headers=tenant_a.headers,
        json={"tenant_id": tenant_b.tenant_id},
    )

    assert response.status_code == 422
    still = client.get(f"/purchase-orders/{po_id}", headers=tenant_a.headers)
    assert still.json()["tenant_id"] == tenant_a.tenant_id


@pytest.mark.parametrize("header", ["X-Tenant-ID", "X-Tenant", "Tenant-Id", "X-Company-ID"])
def test_req8_tenant_headers_are_ignored(client, tenant_a, tenant_b, header):
    headers = {**tenant_a.headers, header: str(tenant_b.tenant_id)}

    listed = client.get("/purchase-orders", headers=headers)
    assert ids(listed) == set(tenant_a.order_ids)

    foreign = client.get(f"/purchase-orders/{tenant_b.order_ids[0]}", headers=headers)
    assert foreign.status_code == 404


def test_req8_tenant_query_parameter_is_ignored(client, tenant_a, tenant_b):
    listed = client.get(
        f"/purchase-orders?tenant_id={tenant_b.tenant_id}", headers=tenant_a.headers
    )
    assert listed.status_code == 200
    assert ids(listed) == set(tenant_a.order_ids)

    deleted = client.delete(
        f"/purchase-orders/{tenant_b.order_ids[0]}?tenant_id={tenant_b.tenant_id}",
        headers=tenant_a.headers,
    )
    assert deleted.status_code == 404


def test_req8_tenant_claim_inside_a_validly_signed_token_is_ignored(
    client, settings, tenant_a, tenant_b
):
    """Even a correctly signed token with a tenant_id claim cannot choose the tenant:
    the server takes the tenant from the users table, not from token claims."""
    now = datetime.now(UTC)
    token = jwt.encode(
        {
            "sub": str(tenant_a.user_id),
            "tenant_id": tenant_b.tenant_id,
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": now,
            "exp": now + timedelta(minutes=5),
        },
        settings.jwt_secret.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )
    headers = {"Authorization": f"Bearer {token}"}

    assert ids(client.get("/purchase-orders", headers=headers)) == set(tenant_a.order_ids)
    assert (
        client.get(f"/purchase-orders/{tenant_b.order_ids[0]}", headers=headers).status_code == 404
    )
    assert client.get("/auth/me", headers=headers).json()["tenant_id"] == tenant_a.tenant_id


def test_req8_tenant_follows_database_membership(client, db, tenant_a, tenant_b):
    """The tenant is read from the database on every request, so a membership
    change takes effect at once, with the same token."""
    user = db.get(User, tenant_a.user_id)
    user.tenant_id = tenant_b.tenant_id
    db.commit()

    response = client.get("/purchase-orders", headers=tenant_a.headers)
    assert ids(response) == set(tenant_b.order_ids)


# --- Requirement 9: new orders belong to the authenticated tenant --------------------


def test_req9_created_order_belongs_to_authenticated_tenant(
    client, db, tenant_a, tenant_b, new_order_body
):
    response = client.post("/purchase-orders", headers=tenant_a.headers, json=new_order_body)

    assert response.status_code == 201
    created = response.json()
    assert created["tenant_id"] == tenant_a.tenant_id
    assert created["created_by_user_id"] == tenant_a.user_id

    row = db.get(PurchaseOrder, created["id"])
    assert row.tenant_id == tenant_a.tenant_id  # checked in the database too

    assert created["id"] in ids(client.get("/purchase-orders", headers=tenant_a.headers))
    assert (
        client.get(f"/purchase-orders/{created['id']}", headers=tenant_b.headers).status_code == 404
    )


def test_req9_po_numbers_are_unique_per_tenant_only(client, tenant_a, tenant_b, new_order_body):
    assert (
        client.post("/purchase-orders", headers=tenant_a.headers, json=new_order_body).status_code
        == 201
    )
    # Same number again in the same tenant: conflict.
    assert (
        client.post("/purchase-orders", headers=tenant_a.headers, json=new_order_body).status_code
        == 409
    )
    # Same number in another tenant: allowed, and does not reveal tenant A's order.
    other = client.post("/purchase-orders", headers=tenant_b.headers, json=new_order_body)
    assert other.status_code == 201
    assert other.json()["tenant_id"] == tenant_b.tenant_id
