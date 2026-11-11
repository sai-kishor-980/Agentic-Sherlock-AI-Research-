from datetime import datetime, timezone
from fastapi import APIRouter
from sqlalchemy import text

from app.core.config import get_settings
from app.db.session import SessionLocal


router = APIRouter(tags=["health"])


@router.get("/health")
def health_check():
    """Report application, database, and configured subsystem readiness."""
    settings = get_settings()
    db_ok = False
    db_error = None
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
            db_ok = True
    except Exception as exc:
        db_error = str(exc)

    return {
        "product": settings.app_name,
        "status": "ok" if db_ok else "degraded",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database_connected": db_ok,
        "database_error": db_error,
        "default_inference_provider": settings.inference_default_provider,
    }

