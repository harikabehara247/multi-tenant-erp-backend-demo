"""Request and response shapes.

Input models use extra="forbid": a client that sends tenant_id (or any other
unknown field) gets a 422 instead of having the field silently accepted.
"""

from datetime import datetime
from decimal import Decimal
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator


class POStatus(StrEnum):
    draft = "draft"
    submitted = "submitted"
    approved = "approved"
    cancelled = "cancelled"


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1, max_length=200)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 (a token type, not a password)
    expires_in: int


class MeResponse(BaseModel):
    user_id: int
    email: str
    tenant_id: int
    tenant_name: str


class PurchaseOrderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    po_number: str = Field(min_length=1, max_length=50)
    supplier_name: str = Field(min_length=1, max_length=200)
    total_amount: Decimal = Field(ge=0, max_digits=14, decimal_places=2)
    currency: str = Field(default="USD", pattern=r"^[A-Z]{3}$")
    status: POStatus = POStatus.draft
    notes: str | None = Field(default=None, max_length=1000)


class PurchaseOrderUpdate(BaseModel):
    """Partial update. Only the fields listed here can ever change."""

    model_config = ConfigDict(extra="forbid")

    supplier_name: str | None = Field(default=None, min_length=1, max_length=200)
    total_amount: Decimal | None = Field(default=None, ge=0, max_digits=14, decimal_places=2)
    currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")
    status: POStatus | None = None
    notes: str | None = Field(default=None, max_length=1000)

    @model_validator(mode="after")
    def reject_explicit_nulls(self):
        for field in ("supplier_name", "total_amount", "currency", "status"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        return self


class PurchaseOrderRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tenant_id: int
    po_number: str
    supplier_name: str
    status: POStatus
    currency: str
    total_amount: Decimal
    notes: str | None
    created_by_user_id: int
    created_at: datetime
    updated_at: datetime


class PurchaseOrderList(BaseModel):
    items: list[PurchaseOrderRead]
    total: int
    limit: int
    offset: int
