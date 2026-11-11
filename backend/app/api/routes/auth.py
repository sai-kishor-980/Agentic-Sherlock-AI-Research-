from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.rbac import Role, require_roles
from app.core.security import create_access_token, hash_password, verify_password
from app.db.session import get_db
from app.models.entities import Organization, User
from app.schemas.auth import (
    LoginRequest,
    OrganizationCreate,
    OrganizationRead,
    TokenResponse,
    UserCreate,
    UserRead,
)
from app.services.audit_service import record_audit_event


router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    """Authenticate local user credentials and issue scoped JWT."""
    user = db.execute(select(User).where(User.email == payload.email.lower().strip())).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled.")

    token = create_access_token(
        subject=user.id,
        organization_id=user.organization_id,
        role=user.role.value,
        auth_provider=user.auth_provider,
        mfa_verified=user.mfa_verified_at is not None,
    )
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_id=user.id,
        actor_role=user.role.value,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
    )
    db.commit()
    return TokenResponse(access_token=token, user=UserRead.model_validate(user))


@router.get("/me", response_model=UserRead)
def me(current_user: User = Depends(get_current_user)):
    """Return authenticated user profile."""
    return current_user


@router.post("/organizations", response_model=OrganizationRead, status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrganizationCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create a new tenant organization (Platform Admin only)."""
    require_roles(current_user.role, {Role.PLATFORM_ADMIN}, "create organization")
    existing = db.execute(select(Organization).where(Organization.slug == payload.slug)).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Organization slug already exists.")
    org = Organization(
        name=payload.name,
        slug=payload.slug,
        sso_enforced=payload.sso_enforced,
        mfa_required=payload.mfa_required,
    )
    db.add(org)
    db.flush()
    record_audit_event(
        db,
        organization_id=org.id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="organization.create",
        resource_type="organization",
        resource_id=org.id,
        metadata={"slug": org.slug},
    )
    db.commit()
    db.refresh(org)
    return org


@router.get("/organizations", response_model=list[OrganizationRead])
def list_organizations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Platform Admin lists all orgs; tenant users see only their own org."""
    if current_user.role == Role.PLATFORM_ADMIN:
        return list(db.execute(select(Organization).order_by(Organization.created_at)).scalars().all())
    org = db.get(Organization, current_user.organization_id)
    return [org] if org else []


@router.post("/users", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create a user inside the caller's organization (or any org if Platform Admin)."""
    require_roles(current_user.role, {Role.PLATFORM_ADMIN, Role.ORG_ADMIN}, "create user")
    if current_user.role == Role.ORG_ADMIN and payload.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot provision users in another organization.")
    if current_user.role == Role.ORG_ADMIN and payload.role == Role.PLATFORM_ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Org admin cannot assign platform_admin role.")

    org = db.get(Organization, payload.organization_id)
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target organization not found.")

    email_norm = payload.email.lower().strip()
    if db.execute(select(User).where(User.email == email_norm)).scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered.")

    user = User(
        organization_id=payload.organization_id,
        email=email_norm,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=payload.role,
        auth_provider=payload.auth_provider,
        external_subject_id=payload.external_subject_id,
        mfa_enabled=payload.mfa_enabled,
    )
    db.add(user)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="user.create",
        resource_type="user",
        resource_id=user.id,
        metadata={"role": user.role.value, "email": user.email},
    )
    db.commit()
    db.refresh(user)
    return user


@router.get("/users", response_model=list[UserRead])
def list_users(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List users within tenant scope (or all for Platform Admin)."""
    require_roles(
        current_user.role,
        {Role.PLATFORM_ADMIN, Role.ORG_ADMIN, Role.LEAD_INVESTIGATOR},
        "list users",
    )
    stmt = select(User)
    if current_user.role != Role.PLATFORM_ADMIN:
        stmt = stmt.where(User.organization_id == current_user.organization_id)
    return list(db.execute(stmt.order_by(User.created_at)).scalars().all())

