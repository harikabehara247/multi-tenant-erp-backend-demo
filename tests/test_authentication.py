"""Mandatory authentication tests (requirements 6 and 7 in the README) plus sign-in checks."""

import base64
import json
from datetime import UTC, datetime, timedelta

import jwt
import pytest

from app.models import User
from tests.conftest import TEST_PASSWORD

PROTECTED = [
    ("GET", "/purchase-orders"),
    ("GET", "/purchase-orders/1"),
    ("POST", "/purchase-orders"),
    ("PATCH", "/purchase-orders/1"),
    ("DELETE", "/purchase-orders/1"),
    ("GET", "/auth/me"),
]


def call(client, method, path, headers=None):
    body = {} if method in {"POST", "PATCH"} else None
    return client.request(method, path, headers=headers or {}, json=body)


def assert_401(response):
    assert response.status_code == 401
    assert response.json() == {"detail": "Not authenticated"}
    assert response.headers["www-authenticate"] == "Bearer"


def b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def make_token(settings, *, secret=None, algorithm=None, **overrides):
    now = datetime.now(UTC)
    claims = {
        "sub": "1",
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(
        claims,
        secret or settings.jwt_secret.get_secret_value(),
        algorithm=algorithm or settings.jwt_algorithm,
    )


# --- Requirement 6: unauthenticated requests are rejected ---------------------------


@pytest.mark.parametrize("method,path", PROTECTED)
def test_req6_request_without_token_is_rejected(client, tenant_a, method, path):
    assert_401(call(client, method, path))


@pytest.mark.parametrize("value", ["", "Bearer", "Bearer ", "Basic dXNlcjpwYXNz", "Token abc"])
def test_req6_malformed_authorization_header_is_rejected(client, tenant_a, value):
    assert_401(client.get("/purchase-orders", headers={"Authorization": value}))


def test_req6_health_endpoint_is_public(client):
    assert client.get("/health").json() == {"status": "ok"}


# --- Requirement 7: invalid or tampered tokens are rejected -------------------------


def test_req7_garbage_token_is_rejected(client, tenant_a):
    assert_401(client.get("/purchase-orders", headers={"Authorization": "Bearer not.a.jwt"}))


def test_req7_token_signed_with_another_secret_is_rejected(client, settings, tenant_a):
    token = make_token(settings, sub=str(tenant_a.user_id), secret="x" * 48)
    assert_401(client.get("/purchase-orders", headers={"Authorization": f"Bearer {token}"}))


def test_req7_token_with_edited_payload_is_rejected(client, tenant_a, tenant_b):
    """Take Alice's real token and change sub to Bob's id, keeping her signature."""
    header, _payload, signature = tenant_a.token.split(".")
    claims = jwt.decode(tenant_a.token, options={"verify_signature": False})
    claims["sub"] = str(tenant_b.user_id)
    forged = f"{header}.{b64(claims)}.{signature}"

    assert_401(client.get("/purchase-orders", headers={"Authorization": f"Bearer {forged}"}))


def test_req7_token_with_edited_signature_is_rejected(client, tenant_a):
    header, payload, signature = tenant_a.token.split(".")
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    token = f"{header}.{payload}.{flipped}"
    assert_401(client.get("/purchase-orders", headers={"Authorization": f"Bearer {token}"}))


def test_req7_unsigned_alg_none_token_is_rejected(client, settings, tenant_a):
    claims = jwt.decode(tenant_a.token, options={"verify_signature": False})
    token = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(claims)}."
    assert_401(client.get("/purchase-orders", headers={"Authorization": f"Bearer {token}"}))


def test_req7_token_with_other_hmac_algorithm_is_rejected(client, settings, tenant_a):
    token = make_token(settings, sub=str(tenant_a.user_id), algorithm="HS512")
    assert_401(client.get("/purchase-orders", headers={"Authorization": f"Bearer {token}"}))


def test_req7_expired_token_is_rejected(client, settings, tenant_a):
    past = datetime.now(UTC) - timedelta(hours=1)
    token = make_token(
        settings, sub=str(tenant_a.user_id), iat=past - timedelta(minutes=5), exp=past
    )
    assert_401(client.get("/purchase-orders", headers={"Authorization": f"Bearer {token}"}))


@pytest.mark.parametrize("claim,value", [("aud", "some-other-api"), ("iss", "someone-else")])
def test_req7_token_for_another_audience_or_issuer_is_rejected(
    client, settings, tenant_a, claim, value
):
    token = make_token(settings, sub=str(tenant_a.user_id), **{claim: value})
    assert_401(client.get("/purchase-orders", headers={"Authorization": f"Bearer {token}"}))


@pytest.mark.parametrize("missing", ["sub", "exp", "iat", "iss", "aud"])
def test_req7_token_missing_a_required_claim_is_rejected(client, settings, tenant_a, missing):
    claims = {"sub": str(tenant_a.user_id), missing: None}  # None means "leave it out"
    token = make_token(settings, **claims)
    assert_401(client.get("/purchase-orders", headers={"Authorization": f"Bearer {token}"}))


@pytest.mark.parametrize("sub", ["not-a-number", "999999"])
def test_req7_token_for_unknown_user_is_rejected(client, settings, tenant_a, sub):
    token = make_token(settings, sub=sub)
    assert_401(client.get("/purchase-orders", headers={"Authorization": f"Bearer {token}"}))


def test_req7_token_of_deactivated_user_is_rejected(client, db, tenant_a):
    user = db.get(User, tenant_a.user_id)
    user.is_active = False
    db.commit()
    assert_401(client.get("/purchase-orders", headers=tenant_a.headers))


# --- Sign-in ------------------------------------------------------------------------


def test_login_returns_working_token_and_me_shows_db_tenant(client, tenant_a):
    response = client.post("/auth/token", json={"email": tenant_a.email, "password": TEST_PASSWORD})
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer" and body["expires_in"] > 0

    me = client.get("/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.json()["tenant_id"] == tenant_a.tenant_id
    assert me.json()["email"] == tenant_a.email


def test_token_carries_no_tenant_claim(tenant_a):
    claims = jwt.decode(tenant_a.token, options={"verify_signature": False})
    assert "tenant_id" not in claims and "tenant" not in claims


@pytest.mark.parametrize(
    "email,password",
    [
        ("alice@tenant-a.example", "wrong-password"),
        ("nobody@tenant-a.example", TEST_PASSWORD),
    ],
)
def test_login_with_bad_credentials_gives_one_generic_error(client, tenant_a, email, password):
    response = client.post("/auth/token", json={"email": email, "password": password})
    assert response.status_code == 401
    assert response.json() == {"detail": "Incorrect email or password"}


def test_login_of_deactivated_user_is_refused(client, db, tenant_a):
    db.get(User, tenant_a.user_id).is_active = False
    db.commit()
    response = client.post("/auth/token", json={"email": tenant_a.email, "password": TEST_PASSWORD})
    assert response.status_code == 401


def test_login_rejects_tenant_id_field(client, tenant_a, tenant_b):
    response = client.post(
        "/auth/token",
        json={"email": tenant_a.email, "password": TEST_PASSWORD, "tenant_id": tenant_b.tenant_id},
    )
    assert response.status_code == 422
