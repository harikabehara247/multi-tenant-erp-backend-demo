"""Purchase order CRUD.

Every handler takes `principal: CurrentPrincipal` and passes
`tenant_id=principal.tenant_id` to the repository. No handler accepts a tenant
id from the request. A record of another tenant returns 404 (not 403), so a
caller cannot even learn that the id exists.
"""

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Response, status

from app import repository
from app.deps import CurrentPrincipal, DbSession
from app.schemas import (
    PurchaseOrderCreate,
    PurchaseOrderList,
    PurchaseOrderRead,
    PurchaseOrderUpdate,
)

router = APIRouter(prefix="/purchase-orders", tags=["purchase orders"])

NOT_FOUND = "Purchase order not found"


@router.get("", response_model=PurchaseOrderList)
def list_orders(
    principal: CurrentPrincipal,
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PurchaseOrderList:
    items, total = repository.list_purchase_orders(
        db, tenant_id=principal.tenant_id, limit=limit, offset=offset
    )
    return PurchaseOrderList(
        items=[PurchaseOrderRead.model_validate(po) for po in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{po_id}", response_model=PurchaseOrderRead)
def get_order(po_id: int, principal: CurrentPrincipal, db: DbSession) -> PurchaseOrderRead:
    po = repository.get_purchase_order(db, tenant_id=principal.tenant_id, po_id=po_id)
    if po is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND)
    return PurchaseOrderRead.model_validate(po)


@router.post("", response_model=PurchaseOrderRead, status_code=status.HTTP_201_CREATED)
def create_order(
    body: PurchaseOrderCreate, principal: CurrentPrincipal, db: DbSession
) -> PurchaseOrderRead:
    try:
        po = repository.create_purchase_order(
            db, tenant_id=principal.tenant_id, user_id=principal.user_id, data=body
        )
    except repository.DuplicatePONumberError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A purchase order with this number already exists",
        ) from None
    return PurchaseOrderRead.model_validate(po)


@router.patch("/{po_id}", response_model=PurchaseOrderRead)
def update_order(
    po_id: int, body: PurchaseOrderUpdate, principal: CurrentPrincipal, db: DbSession
) -> PurchaseOrderRead:
    po = repository.update_purchase_order(db, tenant_id=principal.tenant_id, po_id=po_id, data=body)
    if po is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND)
    return PurchaseOrderRead.model_validate(po)


@router.delete("/{po_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_order(po_id: int, principal: CurrentPrincipal, db: DbSession) -> Response:
    if not repository.delete_purchase_order(db, tenant_id=principal.tenant_id, po_id=po_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
