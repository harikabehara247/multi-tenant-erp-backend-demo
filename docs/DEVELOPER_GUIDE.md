# Developer guide: how tenant isolation works

This guide walks through the code that keeps Tenant A and Tenant B apart, in the order a
request travels through it. Each code block is copied from the source (docstrings trimmed); the notes
under it explain every line. After reading it you should be able to review the design, re-implement
it in another project, or change it safely.

## The one rule

> **The tenant of a request is decided once, on the server, from a verified token plus the
> users table. Every purchase order query then filters by that tenant.**

Two layers enforce it:

1. **Identity and membership** (`app/deps.py`, `app/security.py`): who is calling and which
   tenant they belong to.
2. **Scoped data access** (`app/repository.py`): every read and write includes
   `tenant_id = <caller's tenant>`.

If either layer is skipped, isolation breaks. The tests in `tests/test_tenant_isolation.py`
exist to catch that.

---

## Step 1. The data model gives every row an owner (`app/models.py`)

```python
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(
        ForeignKey("tenants.id", ondelete="RESTRICT"), index=True
    )
```

- `tenant_id` on `users` **is the membership**. A user belongs to exactly one tenant, and only
  the database says which. `Mapped[int]` (not `int | None`) makes the column `NOT NULL`.
- `ForeignKey(..., ondelete="RESTRICT")`: a tenant cannot be deleted while users point at it,
  so a user can never end up with a dangling tenant. (`app/db.py` turns on SQLite foreign key
  enforcement with `PRAGMA foreign_keys=ON`, because SQLite ignores them by default.)
- `index=True`: lookups by tenant stay fast.

```python
class PurchaseOrder(Base):
    __table_args__ = (
        UniqueConstraint("tenant_id", "po_number", name="uq_purchase_orders_tenant_po_number"),
    )
    tenant_id: Mapped[int] = mapped_column(
        ForeignKey("tenants.id", ondelete="RESTRICT"), index=True
    )
```

- Every purchase order has a non-nullable `tenant_id`. There is no "shared" order.
- The unique constraint is on `(tenant_id, po_number)`, not on `po_number` alone. If it were
  global, Tenant B trying to create `PO-A-0001` would get "already exists" and learn that
  another company uses that number. Scoping it per tenant avoids that leak.

---

## Step 2. Tokens prove identity only (`app/security.py`)

### Creating a token

```python
def create_access_token(user_id: int, settings: Settings) -> str:
    now = datetime.now(UTC)
    claims = {
        "sub": str(user_id),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=settings.access_token_expire_minutes),
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(
        claims, settings.jwt_secret.get_secret_value(), algorithm=settings.jwt_algorithm
    )
```

- `sub`: the user id, as a string (the JWT standard says `sub` is a string).
- **There is no `tenant_id` claim on purpose.** If the tenant were in the token, the server
  would have to trust it, and a membership change would not apply until the token expired.
  The test `test_token_carries_no_tenant_claim` guards this.
- `iss` / `aud`: who issued the token and which API it is for. A token minted by another
  service that happens to share the secret is still rejected.
- `iat` / `nbf` / `exp`: issued-at, not-before and expiry. Expiry limits how long a stolen token
  works.
- `jti`: a random id per token, useful for logging or a future revocation list.
- `jwt.encode(...)`: signs header and claims with HMAC using `JWT_SECRET`. Anyone can *read* a
  JWT, but nobody without the secret can *change* it without breaking the signature.
- `settings.jwt_secret.get_secret_value()`: the secret is a `SecretStr`, so it shows as
  `**********` in logs and reprs and has to be unwrapped deliberately.

### Verifying a token

```python
def decode_access_token(token: str, settings: Settings) -> int:
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=[settings.jwt_algorithm],  # pinned: blocks "none" and algorithm swaps
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            options={"require": ["sub", "exp", "iat", "iss", "aud"]},
        )
        return int(claims["sub"])
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        raise InvalidTokenError("invalid token") from exc
```

- `jwt.decode(token, secret, ...)` recomputes the signature and compares it. An edited payload
  or signature fails here (tests `test_req7_token_with_edited_payload_is_rejected`,
  `..._edited_signature_...`).
- `algorithms=[settings.jwt_algorithm]`: the server decides the algorithm, not the token
  header. This blocks the classic `alg: none` attack and switching to another algorithm
  (tests `..._alg_none_...`, `..._other_hmac_algorithm_...`).
- `audience=` / `issuer=`: wrong `aud` or `iss` is rejected.
- `options={"require": [...]}`: a token missing any of these claims is rejected, so a token
  without `exp` cannot live forever.
- Expiry (`exp`) and not-before (`nbf`) are checked automatically by PyJWT.
- `int(claims["sub"])`: a non-numeric `sub` raises `ValueError`.
- `except (...)`: every failure becomes one `InvalidTokenError`. The caller never sees which
  check failed.

### Passwords

`hash_password` uses `hashlib.scrypt` with a random 16-byte salt and stores
`scrypt$<salt>$<digest>`. `verify_password` recomputes and compares with
`hmac.compare_digest` (constant time). `DUMMY_PASSWORD_HASH` lets sign-in spend the same time
for an unknown email as for a wrong password (`app/routers/auth.py`), so response time does
not reveal which emails exist.

---

## Step 3. The tenant is decided in one place (`app/deps.py`)

This is the heart of the design. Every protected route depends on it.

```python
bearer_scheme = HTTPBearer(auto_error=False)
```

- Reads the `Authorization: Bearer <token>` header. `auto_error=False` means FastAPI hands us
  `None` instead of raising its own error, so every failure gets the same 401 response.

```python
@dataclass(frozen=True)
class Principal:
    user_id: int
    tenant_id: int
    email: str
```

- The verified caller. `frozen=True` makes it read-only: no route code can do
  `principal.tenant_id = 2` by accident.

```python
def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )
```

- One response for "no token", "bad token", "expired token", "unknown user" and "deactivated
  user". An attacker cannot tell them apart.

```python
def get_current_principal(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Principal:
```

- FastAPI injects three things: the bearer credentials (or `None`), a database session for this
  request, and the settings. Notice what is **not** a parameter: no header like `X-Tenant-ID`,
  no query parameter, no body. The function cannot read a client-supplied tenant because it
  never receives one.

```python
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
```

- No header, or a scheme other than Bearer (for example `Basic`): 401.

```python
    try:
        user_id = decode_access_token(credentials.credentials, settings)
    except InvalidTokenError:
        raise _unauthorized() from None
```

- **Identity.** Verify the token (Step 2) and get the user id. `from None` hides the internal
  error detail from the exception chain.

```python
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise _unauthorized()
```

- **Membership.** Load the user from the database on every request. This is a parameterised
  ORM query (`WHERE users.id = ?`).
- If the user was deleted or deactivated after the token was issued, access stops at once,
  without waiting for the token to expire (test `test_req7_token_of_deactivated_user_is_rejected`).

```python
    return Principal(user_id=user.id, tenant_id=user.tenant_id, email=user.email)
```

- **The tenant comes from `user.tenant_id`, the database row.** Not from the token, not from the
  request. If an admin moves the user to another tenant, the next request uses the new tenant
  (test `test_req8_tenant_follows_database_membership`).

```python
CurrentPrincipal = Annotated[Principal, Depends(get_current_principal)]
```

- A shorthand. Writing `principal: CurrentPrincipal` in a route both requires authentication
  and gives the route the verified tenant.

---

## Step 4. Input cannot carry a tenant (`app/schemas.py`)

```python
class PurchaseOrderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    po_number: str = Field(min_length=1, max_length=50)
    supplier_name: str = Field(min_length=1, max_length=200)
    total_amount: Decimal = Field(ge=0, max_digits=14, decimal_places=2)
    currency: str = Field(default="USD", pattern=r"^[A-Z]{3}$")
    status: POStatus = POStatus.draft
    notes: str | None = Field(default=None, max_length=1000)
```

- The model lists exactly the fields a client may set. `tenant_id`, `id`,
  `created_by_user_id` and timestamps are absent.
- `extra="forbid"`: if the body contains any other key, such as `"tenant_id": 2`, Pydantic
  rejects it and FastAPI returns **422**. The alternative, `extra="ignore"`, would also be safe
  (the field would be dropped), but rejecting it is clearer: the client learns that the field is
  not allowed instead of believing it worked (tests `test_req8_tenant_id_in_create_body_is_rejected`,
  `..._in_update_body_...`).
- The `Field(...)` limits validate the rest: no negative amounts, ISO-style currency codes, and
  bounded string lengths.

`PurchaseOrderUpdate` follows the same pattern with every field optional, and also has no
`po_number`, so a PO number cannot be changed after creation.

---

## Step 5. Every query is scoped (`app/repository.py`)

Every function takes `tenant_id` as a **required keyword argument** (the `*` in the
signature). A call that forgets it fails immediately with a `TypeError`, instead of silently
returning every tenant's data.

### List

```python
def list_purchase_orders(
    db: Session, *, tenant_id: int, limit: int, offset: int
) -> tuple[list[PurchaseOrder], int]:
    base = select(PurchaseOrder).where(PurchaseOrder.tenant_id == tenant_id)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(base.order_by(PurchaseOrder.id).limit(limit).offset(offset)).all()
    return list(rows), total
```

- `base` is the tenant filter, built once. Both the count and the page come from `base`, so the
  total can never include another tenant's rows.
- `PurchaseOrder.tenant_id == tenant_id` produces `WHERE purchase_orders.tenant_id = ?` with
  the value bound as a parameter. No string building, so no SQL injection (test
  `test_sql_like_input_is_stored_as_plain_text`).

### Get one

```python
def get_purchase_order(db: Session, *, tenant_id: int, po_id: int) -> PurchaseOrder | None:
    return db.scalar(
        select(PurchaseOrder).where(
            PurchaseOrder.id == po_id,
            PurchaseOrder.tenant_id == tenant_id,
        )
    )
```

- Both conditions are in **one** query. A common mistake is to load by id first and check the
  tenant afterwards in Python: that works until someone forgets the check. Here, another
  tenant's row is never even loaded; it is simply "not found" (`None`).

### Create

```python
    po = PurchaseOrder(
        **data.model_dump(),
        tenant_id=tenant_id,  # set by the server from the verified principal
        created_by_user_id=user_id,
    )
```

- `data.model_dump()` holds only the validated, allowed fields (Step 4).
- `tenant_id=tenant_id` comes from the principal. Because the schema forbids a `tenant_id`
  field, there is no conflict between the two (test `test_req9_created_order_belongs_to_authenticated_tenant`).
- Before inserting, `_po_number_taken` checks the PO number inside this tenant only. The
  `try/except IntegrityError` around `commit()` handles two simultaneous requests that both
  passed that check: the database constraint catches the second one.

### Update and delete

```python
def update_purchase_order(
    db: Session, *, tenant_id: int, po_id: int, data: PurchaseOrderUpdate
) -> PurchaseOrder | None:
    po = get_purchase_order(db, tenant_id=tenant_id, po_id=po_id)
    if po is None:
        return None
    # exclude_unset: only fields the client actually sent. The schema has no
    # tenant_id, id or created_by field, so those can never be changed here.
    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(po, field, value)
    db.commit()
    db.refresh(po)
    return po
```

- Update and delete **reuse `get_purchase_order`**, so they get the same tenant filter. There is
  no separate "update by id" query that could forget it.
- `exclude_unset=True`: only fields the client actually sent are changed (a true partial
  update). Since the schema has no `tenant_id`, `setattr` can never move an order to another
  tenant.
- `delete_purchase_order` works the same way and returns `False` when the order is not found in
  this tenant.

---

## Step 6. Routes connect the two layers (`app/routers/purchase_orders.py`)

```python
@router.get("/{po_id}", response_model=PurchaseOrderRead)
def get_order(po_id: int, principal: CurrentPrincipal, db: DbSession) -> PurchaseOrderRead:
    po = repository.get_purchase_order(db, tenant_id=principal.tenant_id, po_id=po_id)
    if po is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND)
    return PurchaseOrderRead.model_validate(po)
```

- `principal: CurrentPrincipal` runs Step 3. Without a valid token the handler body never runs.
- `tenant_id=principal.tenant_id`: the only source of the tenant. The same line appears in
  every handler (list, get, create, update, delete).
- **404, not 403.** Returning 403 for another tenant's order would confirm that the id exists.
  The test `test_req3_other_tenants_order_looks_exactly_like_a_missing_one` checks that a
  foreign id and a non-existent id give identical responses.
- `po_id: int`: FastAPI validates the path parameter, so `/purchase-orders/abc` is a 422.

---

## How the tests map to the threats

| Threat | Stopped by | Test |
|---|---|---|
| No token | `credentials is None` in `get_current_principal` | `test_req6_*` |
| Forged or edited token | signature check in `jwt.decode` | `test_req7_*_edited_*`, `*_another_secret_*` |
| `alg: none` / algorithm swap | `algorithms=[...]` pinned | `test_req7_unsigned_alg_none_*`, `*_other_hmac_algorithm_*` |
| Old or foreign token | `exp`, `iss`, `aud`, required claims | `test_req7_expired_*`, `*_audience_or_issuer_*`, `*_missing_a_required_claim_*` |
| Deleted or deactivated user | DB lookup on each request | `test_req7_token_for_unknown_user_*`, `*_deactivated_user_*` |
| Reading another tenant's order | `tenant_id` in the WHERE clause | `test_req3_*`, `test_req3_req4_*` |
| Changing or deleting another tenant's order | update/delete reuse the scoped get | `test_req5_*` |
| Sending `tenant_id` in body | `extra="forbid"` | `test_req8_tenant_id_in_*_body_*` |
| Sending tenant in headers or query string | never read | `test_req8_tenant_headers_*`, `*_query_parameter_*` |
| Adding a tenant claim to a signed token | only `sub` is used; tenant from DB | `test_req8_tenant_claim_inside_a_validly_signed_token_*` |
| New order landing in the wrong tenant | `tenant_id=principal.tenant_id` on insert | `test_req9_*` |

---

## Changing the code safely

**Adding a new tenant-owned resource** (for example invoices):

1. Add a model with `tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)`.
2. Write repository functions that all take `*, tenant_id: int` and put it in every `where(...)`.
   Make update and delete call the scoped get.
3. Write input schemas with `extra="forbid"` and without `tenant_id`.
4. In the router, take `principal: CurrentPrincipal` and pass `tenant_id=principal.tenant_id`.
5. Copy the cross-tenant tests from `tests/test_tenant_isolation.py` for the new resource.

**Supporting users in several companies:** replace `users.tenant_id` with a
`memberships(user_id, tenant_id, role)` table. Let the client *request* an active tenant (for
example a header), then check in `get_current_principal` that a membership row exists for that
user and tenant before building the `Principal`. The client's value becomes a request that the
server verifies, never a fact it trusts.

**Things not to do:**

- Do not add `tenant_id` to the token and trust it.
- Do not read a tenant id from headers, query strings or the body without checking membership.
- Do not write a repository function that queries purchase orders without `tenant_id`.
- Do not load by id and check the tenant afterwards; filter in the query.
- Do not return 403 for another tenant's record; return 404.

## Running only the isolation tests

```bash
python -m pytest tests/test_tenant_isolation.py -v
python -m pytest -k "req8" -v     # just the tenant-id bypass attempts
```
