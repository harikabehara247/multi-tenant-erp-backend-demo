"""Request dependencies: who is calling, and which tenant they belong to.

This is the single place where a request's tenant is decided. It comes from:
  1. a token whose signature and claims we verified (identity), and
  2. the users table (membership).
Nothing the client sends (headers, query strings, body fields) is consulted.
"""

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db import get_db
from app.models import User
from app.security import InvalidTokenError, decode_access_token

# auto_error=False so we return our own uniform 401 instead of FastAPI's 403.
bearer_scheme = HTTPBearer(auto_error=False)


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


@dataclass(frozen=True)
class Principal:
    """The verified caller. frozen=True: route code cannot change the tenant."""

    user_id: int
    tenant_id: int
    email: str


def _unauthorized() -> HTTPException:
    # One generic message for every failure, so callers learn nothing about why.
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_principal(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()

    try:
        user_id = decode_access_token(credentials.credentials, settings)
    except InvalidTokenError:
        raise _unauthorized() from None

    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise _unauthorized()

    return Principal(user_id=user.id, tenant_id=user.tenant_id, email=user.email)


CurrentPrincipal = Annotated[Principal, Depends(get_current_principal)]
DbSession = Annotated[Session, Depends(get_db)]
