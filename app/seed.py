"""Create two fictional companies with users and purchase orders.

Usage:  python -m app.seed
The demo password comes from the DEMO_USER_PASSWORD environment variable.
All names are invented for this demonstration.
"""

import os
import sys
from decimal import Decimal

from sqlalchemy import select

from app.config import Settings
from app.db import Base, build_engine, build_session_factory
from app.models import PurchaseOrder, Tenant, User
from app.security import hash_password

TENANTS = {
    "Tenant A - Harbor Lane Supplies (fictional)": {
        "users": [("alice@tenant-a.example", "Alice Example")],
        "orders": [
            ("PO-A-0001", "Fictional Paper Mill", Decimal("1250.00")),
            ("PO-A-0002", "Imaginary Packaging Co", Decimal("480.50")),
        ],
    },
    "Tenant B - Cedar Point Traders (fictional)": {
        "users": [("bob@tenant-b.example", "Bob Example")],
        "orders": [
            ("PO-B-0001", "Made-up Metals Ltd", Decimal("9900.00")),
        ],
    },
}


def main() -> None:
    password = os.environ.get("DEMO_USER_PASSWORD")
    if not password:
        sys.exit("Set DEMO_USER_PASSWORD before seeding (see .env.example).")

    settings = Settings()
    engine = build_engine(settings.database_url)
    Base.metadata.create_all(engine)
    session_factory = build_session_factory(engine)

    with session_factory() as db:
        for tenant_name, spec in TENANTS.items():
            if db.scalar(select(Tenant).where(Tenant.name == tenant_name)):
                print(f"skip (exists): {tenant_name}")
                continue
            tenant = Tenant(name=tenant_name)
            db.add(tenant)
            db.flush()
            users = []
            for email, full_name in spec["users"]:
                user = User(
                    tenant_id=tenant.id,
                    email=email,
                    full_name=full_name,
                    password_hash=hash_password(password),
                )
                db.add(user)
                users.append(user)
            db.flush()
            for po_number, supplier, amount in spec["orders"]:
                db.add(
                    PurchaseOrder(
                        tenant_id=tenant.id,
                        po_number=po_number,
                        supplier_name=supplier,
                        total_amount=amount,
                        created_by_user_id=users[0].id,
                    )
                )
            print(f"created: {tenant_name}")
        db.commit()


if __name__ == "__main__":
    main()
