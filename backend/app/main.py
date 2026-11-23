import sys
from pathlib import Path

# Ensure backend directory, repository root, and forensic modules are in sys.path
_BACKEND_DIR = Path(__file__).resolve().parents[1]
_REPO_ROOT = _BACKEND_DIR.parent
for _p in (_BACKEND_DIR, _REPO_ROOT, _REPO_ROOT / "forensic"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import logging
# Suppress harmless Scapy offline Windows warning regarding live-capture libpcap provider
logging.getLogger("scapy.loading").setLevel(logging.ERROR)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import audit, auth, cases, events, evidence, health, intelligence, investigations, reports, sis
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.vault_crypto import validate_production_security_settings
from app.db.base import Base
from app.db.session import engine
import app.models  # noqa: F401


def create_app() -> FastAPI:
    """Instantiate and configure the Agentic Sherlock AI FastAPI application."""
    configure_logging()
    settings = get_settings()
    validate_production_security_settings(settings)

    app = FastAPI(
        title=settings.app_name,
        description="H-MACFR — Hierarchical Multi-Agent Cognitive Forensic Reconstruction Framework",
        version="0.1.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_origin_regex=r".*",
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
    app.include_router(evidence.vault_router, prefix=prefix)
    app.include_router(audit.router, prefix=prefix)
    app.include_router(events.router, prefix=prefix)
    app.include_router(investigations.router, prefix=prefix)
    app.include_router(intelligence.router, prefix=prefix)
    app.include_router(sis.router, prefix=prefix)
    app.include_router(reports.router, prefix=prefix)

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)

