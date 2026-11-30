import sqlite3
from collections.abc import Callable
from dataclasses import dataclass

from backend.app.config import Settings
from backend.app.db.connection import transaction
from backend.app.errors import AppError, ErrorCode
from backend.app.repository.sessions import SessionRepository
from backend.app.repository.users import UserRepository
from backend.app.security.passwords import dummy_hash, verify_password
from backend.app.security.tokens import hash_token, new_token
from backend.app.services.audit import AuditAction, AuditService
from backend.app.util import utcnow

TOUCH_INTERVAL_SECONDS = 60


@dataclass(frozen=True)
class LoginResult:
    token: str
    csrf_token: str
    user: dict


@dataclass(frozen=True)
class AuthContext:
    user: dict
    session: dict


class AuthService:
    def __init__(self, conn: sqlite3.Connection, settings: Settings, clock: Callable[[], int] = utcnow):
        self.conn = conn
        self.settings = settings
        self.clock = clock
        self.users = UserRepository(conn)
        self.sessions = SessionRepository(conn)
        self.audit = AuditService(conn, clock)

    def login(
        self, username: str, password: str, *, request_id: str | None = None, source_ip: str | None = None
    ) -> LoginResult:
        now = self.clock()
        user = self.users.get_by_username(username)
        reason = self._failure_reason(user, password, now)
        if reason is None:
            return self._start_session(user, now, request_id, source_ip)
        self._record_failure(user, reason, now, request_id, source_ip)
        raise AppError(ErrorCode.AUTH_INVALID_CREDENTIALS)

    def authenticate(self, token: str | None) -> AuthContext:
        if not token:
            raise AppError(ErrorCode.AUTH_REQUIRED)
        now = self.clock()
        token_hash = hash_token(token)
        session = self.sessions.get(token_hash)
        if session is None:
            raise AppError(ErrorCode.AUTH_REQUIRED)
        idle_for = now - session["last_seen_at"]
        if session["expires_at"] <= now or idle_for > self.settings.session_idle_seconds:
            self.sessions.delete(token_hash)
            raise AppError(ErrorCode.SESSION_EXPIRED)
        user = self.users.get_by_id(session["user_id"])
        if user is None or not user["is_active"]:
            self.sessions.delete(token_hash)
            raise AppError(ErrorCode.AUTH_REQUIRED)
        if idle_for >= TOUCH_INTERVAL_SECONDS:
            self.sessions.touch(token_hash, now)
        return AuthContext(user=user, session=session)

    def logout(self, context: AuthContext, *, request_id: str | None = None, source_ip: str | None = None) -> None:
        with transaction(self.conn):
            self.sessions.delete(context.session["token_hash"])
            self.audit.record(
                AuditAction.LOGOUT, "success", actor=context.user, request_id=request_id, source_ip=source_ip
            )

    def _failure_reason(self, user: dict | None, password: str, now: int) -> str | None:
        password_ok = verify_password(password, user["password_hash"] if user else dummy_hash())
        if user is None:
            return "unknown_user"
        if not user["is_active"]:
            return "inactive"
        if user["locked_until"] > now:
            return "locked"
        if not password_ok:
            return "bad_password"
        return None

    def _record_failure(
        self, user: dict | None, reason: str, now: int, request_id: str | None, source_ip: str | None
    ) -> None:
        meta = {"request_id": request_id, "source_ip": source_ip}
        with transaction(self.conn):
            locked_now = False
            if user is not None and reason == "bad_password":
                updated = self.users.register_failed_login(
                    user["id"], now, self.settings.login_max_failures, self.settings.login_lockout_seconds
                )
                locked_now = updated["locked_until"] > now
            self.audit.record(AuditAction.LOGIN, "failure", actor=user, detail={"reason": reason}, **meta)
            if locked_now:
                detail = {"lockout_seconds": self.settings.login_lockout_seconds}
                self.audit.record(AuditAction.LOCKOUT, "failure", actor=user, detail=detail, **meta)

    def _start_session(self, user: dict, now: int, request_id: str | None, source_ip: str | None) -> LoginResult:
        token, csrf_token = new_token(), new_token()
        with transaction(self.conn):
            self.users.register_successful_login(user["id"], now)
            self.sessions.delete_expired(now, self.settings.session_idle_seconds)
            self.sessions.create(
                token_hash=hash_token(token),
                user_id=user["id"],
                csrf_token=csrf_token,
                now=now,
                expires_at=now + self.settings.session_absolute_seconds,
            )
            self.audit.record(AuditAction.LOGIN, "success", actor=user, request_id=request_id, source_ip=source_ip)
        return LoginResult(token=token, csrf_token=csrf_token, user=self.users.get_by_id(user["id"]))
