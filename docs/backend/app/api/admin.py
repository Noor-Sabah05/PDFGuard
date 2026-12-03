from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from backend.app.api.serializers import admin_user_view
from backend.app.deps import LIMIT_SENSITIVE, AuditLog, Clock, UserAdmin, request_meta, require_permission
from backend.app.security.passwords import MAX_PASSWORD_LENGTH
from backend.app.security.rbac import Permission
from backend.app.services.auth import AuthContext

router = APIRouter(prefix="/admin", tags=["admin"])

UserManager = Annotated[AuthContext, Depends(require_permission(Permission.USERS_MANAGE))]
AuditReader = Annotated[AuthContext, Depends(require_permission(Permission.AUDIT_READ))]

Role = Literal["admin", "analyst", "viewer"]
UserId = Annotated[str, Path(max_length=64)]


class CreateUser(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
    role: Role


class UpdateUser(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role | None = None
    is_active: bool | None = None


class ResetPassword(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


@router.get("/users")
def list_users(context: UserManager, service: UserAdmin, clock: Clock):
    return {"items": [admin_user_view(user, clock()) for user in service.list_users()]}


@router.post("/users", status_code=201, dependencies=[LIMIT_SENSITIVE])
def create_user(request: Request, body: CreateUser, context: UserManager, service: UserAdmin, clock: Clock):
    user = service.create_user(
        username=body.username, password=body.password, role=body.role, actor=context.user, **request_meta(request)
    )
    return admin_user_view(user, clock())


@router.patch("/users/{user_id}", dependencies=[LIMIT_SENSITIVE])
def update_user(
    request: Request,
    user_id: UserId,
    body: UpdateUser,
    context: UserManager,
    service: UserAdmin,
    clock: Clock,
    confirm: bool = False,
):
    user = service.update_user(
        actor=context.user,
        user_id=user_id,
        role=body.role,
        is_active=body.is_active,
        confirmed=confirm,
        **request_meta(request),
    )
    return admin_user_view(user, clock())


@router.post("/users/{user_id}/reset-password", dependencies=[LIMIT_SENSITIVE])
def reset_password(
    request: Request,
    user_id: UserId,
    body: ResetPassword,
    context: UserManager,
    service: UserAdmin,
    clock: Clock,
    confirm: bool = False,
):
    target = service.get_user(user_id)
    user = service.reset_password(
        username=target["username"],
        password=body.password,
        actor=context.user,
        confirmed=confirm,
        **request_meta(request),
    )
    return admin_user_view(user, clock())


@router.get("/audit")
def search_audit(
    context: AuditReader,
    service: AuditLog,
    action: Annotated[str | None, Query(max_length=64)] = None,
    outcome: Literal["success", "denied", "failure"] | None = None,
    actor_id: Annotated[str | None, Query(max_length=64)] = None,
    since: Annotated[int | None, Query(ge=0)] = None,
    until: Annotated[int | None, Query(ge=0)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    items, total = service.search(
        action=action, outcome=outcome, actor_id=actor_id, since=since, until=until, limit=limit, offset=offset
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.post("/audit/verify", dependencies=[LIMIT_SENSITIVE])
def verify_audit(request: Request, context: AuditReader, service: AuditLog):
    return service.verify(context.user, **request_meta(request))
