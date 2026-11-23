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
    OrganizationUpdate,
    PasswordChangeRequest,
    TokenResponse,
    UserCreate,
    UserRead,
    UserUpdate,
)
from app.services.audit_service import record_audit_event, require_intact_audit_chain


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
        token_version=user.token_version,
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


@router.post("/logout-all")
def logout_all_sessions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Invalidate all currently issued JWTs for the caller by incrementing token_version."""
    current_user.token_version = int(current_user.token_version or 1) + 1
    record_audit_event(
        db,
        organization_id=current_user.organization_id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="auth.logout_all",
        resource_type="user",
        resource_id=current_user.id,
        metadata={"new_token_version": current_user.token_version},
    )
    db.commit()
    return {
        "revoked": True,
        "user_id": current_user.id,
        "token_version": current_user.token_version,
    }


@router.post("/change-password", response_model=TokenResponse)
def change_password(
    payload: PasswordChangeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Verify current password, rotate credential hash, revoke prior JWTs, and issue a fresh token."""
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password incorrect.")
    current_user.password_hash = hash_password(payload.new_password)
    current_user.token_version = int(current_user.token_version or 1) + 1
    record_audit_event(
        db,
        organization_id=current_user.organization_id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="auth.password_changed",
        resource_type="user",
        resource_id=current_user.id,
        metadata={"new_token_version": current_user.token_version},
    )
    db.commit()
    db.refresh(current_user)
    new_token = create_access_token(
        subject=current_user.id,
        organization_id=current_user.organization_id,
        role=current_user.role.value,
        auth_provider=current_user.auth_provider,
        mfa_verified=current_user.mfa_verified_at is not None,
        token_version=current_user.token_version,
    )
    return TokenResponse(access_token=new_token, user=UserRead.model_validate(current_user))


@router.patch("/organizations/{org_id}", response_model=OrganizationRead)
def update_organization(
    org_id: str,
    payload: OrganizationUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update tenant organization security flags or metadata (Org Admin for own org; Platform Admin for any org)."""
    require_roles(current_user.role, {Role.PLATFORM_ADMIN, Role.ORG_ADMIN}, "update organization")
    if current_user.role == Role.ORG_ADMIN and org_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot modify another organization.")
    org = db.get(Organization, org_id)
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")
    require_intact_audit_chain(db, organization_id=org.id, operation_name="organization.update")

    if payload.name is not None:
        org.name = payload.name
    if payload.sso_enforced is not None:
        org.sso_enforced = payload.sso_enforced
    if payload.mfa_required is not None:
        org.mfa_required = payload.mfa_required
    if payload.is_active is not None:
        if current_user.role != Role.PLATFORM_ADMIN:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only platform_admin may toggle org active status.")
        org.is_active = payload.is_active

    record_audit_event(
        db,
        organization_id=org.id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="organization.update",
        resource_type="organization",
        resource_id=org.id,
        metadata={
            "sso_enforced": org.sso_enforced,
            "mfa_required": org.mfa_required,
            "is_active": org.is_active,
        },
    )
    db.commit()
    db.refresh(org)
    return org


@router.patch("/users/{user_id}", response_model=UserRead)
def update_user(
    user_id: str,
    payload: UserUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update user role, activation, or MFA posture; bumps token_version on privilege or activation change."""
    require_roles(current_user.role, {Role.PLATFORM_ADMIN, Role.ORG_ADMIN}, "update user")
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    if current_user.role == Role.ORG_ADMIN and target.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot manage users outside your organization.")
    if current_user.role == Role.ORG_ADMIN and payload.role == Role.PLATFORM_ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Org admin cannot grant platform_admin role.")

    require_intact_audit_chain(db, organization_id=target.organization_id, operation_name="user.update")

    security_changed = False
    if payload.full_name is not None:
        target.full_name = payload.full_name
    if payload.role is not None and payload.role != target.role:
        target.role = payload.role
        security_changed = True
    if payload.is_active is not None and payload.is_active != target.is_active:
        target.is_active = payload.is_active
        security_changed = True
    if payload.mfa_enabled is not None:
        target.mfa_enabled = payload.mfa_enabled

    if security_changed:
        target.token_version = int(target.token_version or 1) + 1

    record_audit_event(
        db,
        organization_id=target.organization_id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="user.update",
        resource_type="user",
        resource_id=target.id,
        metadata={
            "role": target.role.value,
            "is_active": target.is_active,
            "mfa_enabled": target.mfa_enabled,
            "token_revoked": security_changed,
        },
    )
    db.commit()
    db.refresh(target)
    return target

