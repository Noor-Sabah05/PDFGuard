from __future__ import annotations

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from backend.app.deps import LIMIT_LOGIN, SESSION_COOKIE, AppSettings, Clock, CurrentUser, Db, request_meta
from backend.app.security.passwords import MAX_PASSWORD_LENGTH
from backend.app.security.rbac import permissions_for
from backend.app.services.auth import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


def public_user(user: dict) -> dict:
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "last_login_at": user["last_login_at"],
    }


def session_payload(user: dict, csrf_token: str) -> dict:
    return {
        "user": public_user(user),
        "csrf_token": csrf_token,
        "permissions": sorted(permissions_for(user["role"])),
    }


@router.post("/login", dependencies=[LIMIT_LOGIN])
def login(body: LoginRequest, request: Request, response: Response, conn: Db, clock: Clock, settings: AppSettings):
    result = AuthService(conn, settings, clock).login(body.username, body.password, **request_meta(request))
    response.set_cookie(
        SESSION_COOKIE,
        result.token,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        path="/",
    )
    return session_payload(result.user, result.csrf_token)


@router.post("/logout")
def logout(request: Request, response: Response, context: CurrentUser, conn: Db, clock: Clock, settings: AppSettings):
    AuthService(conn, settings, clock).logout(context, **request_meta(request))
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"status": "ok"}


@router.get("/me")
def me(context: CurrentUser):
    return session_payload(context.user, context.session["csrf_token"])
