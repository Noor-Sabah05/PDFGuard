from enum import StrEnum

ROLES = ("admin", "analyst", "viewer")


class Permission(StrEnum):
    CASE_UPLOAD = "case.upload"
    CASE_READ_OWN = "case.read_own"
    CASE_READ_ALL = "case.read_all"
    CASE_RERUN = "case.rerun"
    CASE_DELETE = "case.delete"
    CASE_EXPORT = "case.export"
    RULES_READ = "rules.read"
    RULES_WRITE = "rules.write"
    AUDIT_READ = "audit.read"
    USERS_MANAGE = "users.manage"


ROLE_PERMISSIONS = {
    "admin": frozenset(Permission),
    "analyst": frozenset(
        {
            Permission.CASE_UPLOAD,
            Permission.CASE_READ_OWN,
            Permission.CASE_RERUN,
            Permission.CASE_DELETE,
            Permission.CASE_EXPORT,
            Permission.RULES_READ,
        }
    ),
    "viewer": frozenset({Permission.CASE_READ_ALL}),
}


def permissions_for(role: str) -> frozenset[Permission]:
    return ROLE_PERMISSIONS.get(role, frozenset())


def has_permission(role: str, permission: Permission) -> bool:
    return permission in permissions_for(role)
