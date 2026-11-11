from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import audit, auth, cases, events, evidence, health, intelligence, investigations, reports, sis
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.base import Base
from app.db.session import engine
import app.models  # noqa: F401


def create_app() -> FastAPI:
    """Instantiate and configure the Agentic Sherlock AI FastAPI application."""
    configure_logging()
    settings = get_settings()

    app = FastAPI(
        title=settings.app_name,
        description="H-MACFR — Hierarchical Multi-Agent Cognitive Forensic Reconstruction Framework",
        version="0.1.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Ensure tables exist if launched without prior alembic run in dev
    Base.metadata.create_all(bind=engine)

    prefix = settings.api_prefix
    app.include_router(health.router)
    app.include_router(health.router, prefix=prefix)
    app.include_router(auth.router, prefix=prefix)
    app.include_router(cases.router, prefix=prefix)
    app.include_router(evidence.router, prefix=prefix)
    app.include_router(audit.router, prefix=prefix)
    app.include_router(events.router, prefix=prefix)
    app.include_router(investigations.router, prefix=prefix)
    app.include_router(intelligence.router, prefix=prefix)
    app.include_router(sis.router, prefix=prefix)
    app.include_router(reports.router, prefix=prefix)

    return app


app = create_app()
