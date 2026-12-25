# multi-tenant-erp-backend-demo

A small, standalone FastAPI backend that shows **secure tenant isolation** in an ERP-style
purchase order API. Two fictional companies (Tenant A and Tenant B) each have their own users
and purchase orders, and neither can read, change or delete the other's records.

All data is fictional. This project contains no customer code, credentials or business logic
from any real system.

## Architecture

```
HTTP request
   │  Authorization: Bearer <signed token>
   ▼
app/deps.py  get_current_principal()
   1. verify token signature + exp/iss/aud      (app/security.py)
   2. load the user row from the database        (users.tenant_id = membership)
   3. return Principal(user_id, tenant_id)       (frozen; tenant comes from the DB)
   ▼
app/routers/purchase_orders.py
   every handler passes tenant_id=principal.tenant_id
   ▼
app/repository.py
   every query has WHERE purchase_orders.tenant_id = :tenant_id
   new rows get tenant_id from the principal, never from the request
   ▼
SQLite via SQLAlchemy ORM (bound parameters only)
```

Key design decisions:

| Decision | Why |
|---|---|
| Token holds only `sub` (user id), no tenant id | The client cannot choose a tenant, even with a validly signed token. |
| Tenant read from `users.tenant_id` on every request | Membership changes and deactivation take effect immediately. |
| Input schemas use `extra="forbid"` | A body that sends `tenant_id`, `id` or `created_by_user_id` is rejected with 422. |
| Headers / query strings never read for tenancy | `X-Tenant-ID` or `?tenant_id=` have no effect. |
| Cross-tenant access returns **404**, not 403 | A caller cannot learn whether another tenant's id exists. |
| One repository module, `tenant_id` is a required keyword | There is no code path that queries purchase orders without a tenant. |
| Token checks pin the algorithm and require `exp`, `iat`, `iss`, `aud`, `sub` | Blocks `alg: none`, algorithm swaps, expired and foreign tokens. |
| `JWT_SECRET` required, at least 32 characters | The app will not start with a missing or weak secret. |
| Passwords hashed with scrypt (standard library) and a random salt | No plain-text passwords; constant-time comparison. |
| PO numbers unique per tenant (`UNIQUE(tenant_id, po_number)`) | Tenants can use the same numbering without clashing or leaking. |

### Project layout

```
app/
  config.py            settings from environment variables (secret is required)
  db.py                engine, session per request, SQLite foreign keys on
  models.py            Tenant, User (tenant_id = membership), PurchaseOrder (tenant_id)
  security.py          password hashing, token create/verify
  deps.py              get_current_principal: the single place the tenant is decided
  schemas.py           request/response models (extra="forbid" on inputs)
  repository.py        tenant-scoped ORM queries
  routers/auth.py      POST /auth/token, GET /auth/me
  routers/purchase_orders.py   CRUD
  main.py              create_app() factory
  asgi.py              uvicorn entry point
  seed.py              creates the two fictional tenants
tests/                 pytest suite (81 tests)
docs/DEVELOPER_GUIDE.md      line-by-line walkthrough of the isolation logic
docs/test-results.txt        full output of the test run quoted below
.github/workflows/ci.yml     lint + tests on push and pull request
```

## Setup

Requires Python 3.12.

```bash
python3.12 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env                 # then edit .env and set real values
python -c "import secrets; print(secrets.token_urlsafe(48))"   # paste as JWT_SECRET

python -m app.seed                   # creates Tenant A and Tenant B with fictional data
uvicorn app.asgi:app --reload        # http://127.0.0.1:8000/docs
```

Seeded fictional users (password = your `DEMO_USER_PASSWORD`):

| Tenant | User | Orders |
|---|---|---|
| Tenant A - Harbor Lane Supplies (fictional) | `alice@tenant-a.example` | PO-A-0001, PO-A-0002 |
| Tenant B - Cedar Point Traders (fictional) | `bob@tenant-b.example` | PO-B-0001 |

### Try it

```bash
TOKEN=$(curl -s -X POST localhost:8000/auth/token -H 'content-type: application/json' \
  -d '{"email":"alice@tenant-a.example","password":"<DEMO_USER_PASSWORD>"}' \
  | python -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

curl -s localhost:8000/purchase-orders -H "Authorization: Bearer $TOKEN"
curl -s localhost:8000/purchase-orders/3 -H "Authorization: Bearer $TOKEN" -H "X-Tenant-ID: 2"
# -> {"detail":"Purchase order not found"}  (order 3 belongs to Tenant B)
```

## Configuration

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `JWT_SECRET` | yes | none | HMAC key for signing tokens, at least 32 characters |
| `JWT_ALGORITHM` | no | `HS256` | `HS256`, `HS384` or `HS512` only |
| `JWT_ISSUER` | no | `multi-tenant-erp-backend-demo` | checked on every token |
| `JWT_AUDIENCE` | no | `multi-tenant-erp-backend-demo-api` | checked on every token |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | no | `30` | token lifetime (1 to 1440) |
| `DATABASE_URL` | no | `sqlite:///./demo.db` | SQLAlchemy URL |
| `DEMO_USER_PASSWORD` | for seeding | none | password of the seeded fictional users |

## API endpoints

All `/purchase-orders` endpoints require `Authorization: Bearer <token>`.
Interactive docs: `/docs` (Swagger UI) and `/openapi.json`.

| Method | Path | Success | Errors |
|---|---|---|---|
| GET | `/health` | 200 `{"status":"ok"}` | none (public) |
| POST | `/auth/token` | 200 `{access_token, token_type, expires_in}` | 401 bad credentials, 422 invalid body |
| GET | `/auth/me` | 200 `{user_id, email, tenant_id, tenant_name}` | 401 |
| GET | `/purchase-orders?limit=50&offset=0` | 200 `{items, total, limit, offset}` (own tenant only) | 401, 422 |
| GET | `/purchase-orders/{id}` | 200 purchase order | 401, 404 (missing or other tenant) |
| POST | `/purchase-orders` | 201 purchase order (tenant set by server) | 401, 409 duplicate PO number, 422 |
| PATCH | `/purchase-orders/{id}` | 200 purchase order | 401, 404, 422 |
| DELETE | `/purchase-orders/{id}` | 204 | 401, 404 |

Create body:

```json
{
  "po_number": "PO-A-0003",
  "supplier_name": "Example Office Goods",
  "total_amount": "99.90",
  "currency": "USD",
  "status": "draft",
  "notes": "optional"
}
```

`PATCH` accepts any subset of `supplier_name`, `total_amount`, `currency`, `status`, `notes`.
`status` is one of `draft`, `submitted`, `approved`, `cancelled`. Any other field, including
`tenant_id`, is rejected with 422.

## Tests

```bash
python -m pytest -v
```

Each mandatory requirement maps to tests whose names start with `test_reqN`:

| # | Requirement | Tests | File |
|---|---|---|---|
| 1 | Tenant A can access its own orders | `test_req1_*`, `test_req1_req2_*` | test_tenant_isolation.py |
| 2 | Tenant B can access its own orders | `test_req1_req2_*` | test_tenant_isolation.py |
| 3 | Tenant A cannot access Tenant B's orders | `test_req3_*`, `test_req3_req4_*` | test_tenant_isolation.py |
| 4 | Tenant B cannot access Tenant A's orders | `test_req3_req4_*` | test_tenant_isolation.py |
| 5 | Cross-tenant updates and deletions are rejected (both directions) | `test_req5_*` | test_tenant_isolation.py |
| 6 | Unauthenticated requests are rejected (every endpoint) | `test_req6_*` | test_authentication.py |
| 7 | Invalid or tampered tokens are rejected (wrong secret, edited payload, edited signature, `alg: none`, other algorithm, expired, wrong audience/issuer, missing claims, unknown or deactivated user) | `test_req7_*` | test_authentication.py |
| 8 | A different tenant id cannot bypass security (body field, headers, query string, extra claim in a validly signed token; tenant follows DB membership) | `test_req8_*` | test_tenant_isolation.py |
| 9 | New orders belong to the authenticated tenant (checked in the response and in the DB) | `test_req9_*` | test_tenant_isolation.py |

Additional tests cover sign-in, input validation, protected fields, SQL-like input stored as
plain text, pagination limits, password hashing and configuration safety.

Each test gets a fresh in-memory SQLite database and a random signing secret, so the suite needs
no `.env` and no stored secret.

### Original test results (before independent review)

Run on 2026-12-25 in a Linux container, Python 3.12.3, with the pinned versions in
`requirements.txt`. Full verbose output: [docs/test-results.txt](docs/test-results.txt).

```
platform linux -- Python 3.12.3, pytest-9.2.0, pluggy-1.7.0
collected 76 items
...
============================= 76 passed in 10.61s ==============================
```

Per requirement (number of test cases, all passed): req 1 and 2: 5, req 3 and 4: 3,
req 5: 4, req 6: 12, req 7: 17, req 8: 9, req 9: 2; plus 24 additional tests.
`ruff check .` and `ruff format --check .` also passed.

### Independent verification (2026-12-25)

The original 76 tests passed independently. An AI-assisted review added validation to reject
explicit null values for non-nullable purchase order fields in PATCH requests, while allowing
notes to be cleared. Five regression tests were added.

```
Python 3.12.16
ruff check .: All checks passed!
ruff format --check .: 21 files already formatted
python -m pytest -q: 81 passed in 15.32s
```

The GitHub Actions workflow in `.github/workflows/ci.yml` runs the same lint and test commands.
See the Actions tab for remote results.

## Known limitations (intentional for a demo)

- One tenant per user. Multi-company users would need a memberships table plus an explicit,
  server-checked "active tenant" choice.
- No roles or per-user permissions inside a tenant; every active user of a tenant can manage
  its purchase orders.
- Tables are created at startup; production would use migrations (for example Alembic).
- No refresh tokens, token revocation list, rate limiting or audit log. Deactivating a user does
  revoke access immediately, because the user row is checked on each request.
- SQLite stores timestamps without a time zone; a production database such as PostgreSQL would
  keep them as `timestamptz`.
- For defence in depth on PostgreSQL, row-level security policies could enforce the same
  `tenant_id` rule inside the database.

## AI-assisted development

This project was generated with an AI coding assistant (Anthropic's Claude, via Claude Code)
from a written specification provided by the repository owner. The AI wrote the source code,
tests, CI workflow and documentation, and ran the test suite; the results above are the real
output of that run, not invented.

The repository owner's contribution is the specification and requirements, and any review,
changes and verification they make after receiving it. Before presenting this work, the owner
should review the code (the developer guide is written for that), run the tests themselves,
and describe the authorship in these terms. Nothing here claims production use: it is a
demonstration project.

## License

Provided for portfolio review; no additional license has been selected.
