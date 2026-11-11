from enum import Enum
from fastapi import HTTPException, status


class Role(str, Enum):
    """Organization and case-scoped RBAC roles."""

    PLATFORM_ADMIN = "platform_admin"
    ORG_ADMIN = "org_admin"
    LEAD_INVESTIGATOR = "lead_investigator"
    INVESTIGATOR = "investigator"
    FORENSIC_ANALYST = "forensic_analyst"
    REVIEWER = "reviewer"
    CASE_AUDITOR = "case_auditor"
    EXTERNAL_COLLABORATOR = "external_collaborator"


# Roles authorized to create cases in their organization
CASE_CREATOR_ROLES = {
    Role.ORG_ADMIN,
    Role.LEAD_INVESTIGATOR,
    Role.INVESTIGATOR,
}

# Roles authorized to register/modify custody/authorize examination
EVIDENCE_OPERATOR_ROLES = {
    Role.ORG_ADMIN,
    Role.LEAD_INVESTIGATOR,
    Role.INVESTIGATOR,
    Role.FORENSIC_ANALYST,
}

# Roles authorized to run extraction, agents, correlation, SIS drafts
INVESTIGATION_EXECUTION_ROLES = {
    Role.LEAD_INVESTIGATOR,
    Role.INVESTIGATOR,
    Role.FORENSIC_ANALYST,
}

# Roles authorized to approve an SIS snapshot & seal approved reports
APPROVAL_ROLES = {
    Role.LEAD_INVESTIGATOR,
    Role.REVIEWER,
}

# Roles authorized to challenge findings/hypotheses
CHALLENGE_ROLES = {
    Role.LEAD_INVESTIGATOR,
    Role.INVESTIGATOR,
    Role.FORENSIC_ANALYST,
    Role.REVIEWER,
    Role.CASE_AUDITOR,
}

# Roles permitted to view case read-only artifacts within their tenant
TENANT_CASE_READ_ROLES = {
    Role.ORG_ADMIN,
    Role.LEAD_INVESTIGATOR,
    Role.INVESTIGATOR,
    Role.FORENSIC_ANALYST,
    Role.REVIEWER,
    Role.CASE_AUDITOR,
}


def ensure_not_platform_admin_on_private_evidence(role: Role) -> None:
    """Platform administrators must never automatically access private evidence."""
    if role == Role.PLATFORM_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Platform administrators are prohibited from accessing private tenant case evidence.",
        )


def require_roles(user_role: Role, allowed_roles: set[Role], action: str) -> None:
    """Enforce role membership for a domain action."""
    if user_role not in allowed_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{user_role.value}' is not permitted to perform: {action}.",
        )

