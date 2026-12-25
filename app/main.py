"""FastAPI application factory."""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.config import Settings
from app.db import Base, build_engine, build_session_factory
from app.routers import auth, purchase_orders


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()  # reads environment variables / .env
    engine = build_engine(settings.database_url)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        # Demo convenience: create tables on start. A production service would
        # use migrations (for example Alembic) instead.
        Base.metadata.create_all(engine)
        yield
        engine.dispose()

    app = FastAPI(
        title="Multi-tenant ERP backend demo",
        version="1.0.0",
        description="Purchase orders with strict tenant isolation. Fictional data only.",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = build_session_factory(engine)

    app.include_router(auth.router)
    app.include_router(purchase_orders.router)

    @app.get("/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app
