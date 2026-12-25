"""Tenant-scoped data access for purchase orders.

Rule: every function takes tenant_id as a required keyword argument and puts it
in the WHERE clause (or on the new row). There is no function that reads or
writes a purchase order without a tenant. All queries are built with the
SQLAlchemy ORM, so values are sent as bound parameters, never pasted into SQL.
"""

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import PurchaseOrder
from app.schemas import PurchaseOrderCreate, PurchaseOrderUpdate


class DuplicatePONumberError(Exception):
    pass


def list_purchase_orders(
    db: Session, *, tenant_id: int, limit: int, offset: int
) -> tuple[list[PurchaseOrder], int]:
    base = select(PurchaseOrder).where(PurchaseOrder.tenant_id == tenant_id)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(base.order_by(PurchaseOrder.id).limit(limit).offset(offset)).all()
    return list(rows), total


def get_purchase_order(db: Session, *, tenant_id: int, po_id: int) -> PurchaseOrder | None:
    # Both conditions in one query: a row of another tenant is simply "not found".
    return db.scalar(
        select(PurchaseOrder).where(
            PurchaseOrder.id == po_id,
            PurchaseOrder.tenant_id == tenant_id,
        )
    )


def create_purchase_order(
    db: Session, *, tenant_id: int, user_id: int, data: PurchaseOrderCreate
) -> PurchaseOrder:
    if _po_number_taken(db, tenant_id=tenant_id, po_number=data.po_number):
        raise DuplicatePONumberError(data.po_number)
    po = PurchaseOrder(
        **data.model_dump(),
        tenant_id=tenant_id,  # set by the server from the verified principal
        created_by_user_id=user_id,
    )
    db.add(po)
    try:
        db.commit()
    except IntegrityError as exc:  # two requests raced past the check above
        db.rollback()
        raise DuplicatePONumberError(data.po_number) from exc
    db.refresh(po)
    return po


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


def delete_purchase_order(db: Session, *, tenant_id: int, po_id: int) -> bool:
    po = get_purchase_order(db, tenant_id=tenant_id, po_id=po_id)
    if po is None:
        return False
    db.delete(po)
    db.commit()
    return True


def _po_number_taken(db: Session, *, tenant_id: int, po_number: str) -> bool:
    return (
        db.scalar(
            select(PurchaseOrder.id).where(
                PurchaseOrder.tenant_id == tenant_id,
                PurchaseOrder.po_number == po_number,
            )
        )
        is not None
    )
