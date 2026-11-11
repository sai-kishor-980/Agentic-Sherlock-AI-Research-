from typing import Any, Optional
from sqlalchemy.orm import Session

from app.models.entities import AuditLog


def record_audit_event(
    db: Session,
    *,
    organization_id: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    case_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
    outcome: str = "SUCCESS",
    metadata: Optional[dict[str, Any]] = None,
) -> AuditLog:
    """Append an auditable event to the tenant/case audit log."""
    entry = AuditLog(
        organization_id=organization_id,
        case_id=case_id,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        metadata_json=metadata or {},
    )
    db.add(entry)
    db.flush()
    return entry

