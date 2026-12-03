"""Administrative commands, e.g. creating the first admin or recovering a locked-out account.

python -m backend.app.cli create-user --username admin --role admin
python -m backend.app.cli reset-password --username admin
"""

import argparse
import json
import getpass
import sys

from backend.app.config import Settings
from backend.app.db.connection import connect, init_db
from backend.app.errors import AppError
from backend.app.security.passwords import MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH
from backend.app.repository.audit import AuditRepository
from backend.app.security.rbac import ROLES
from backend.app.services.users import UserService


def _read_password() -> str | None:
    password = getpass.getpass(
        f"Password ({MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH} characters, "
        "must differ from the username even when ignoring case): "
    )
    if password != getpass.getpass("Confirm password: "):
        print("Error: passwords do not match.", file=sys.stderr)
        return None
    return password


def _report(error: AppError) -> int:
    print(f"Error: {error.code.value}", file=sys.stderr)
    for item in error.details or []:
        print(f"  {item['field']}: {item['issue']}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="backend.app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-user", help="create a user")
    create.add_argument("--username", required=True)
    create.add_argument("--role", required=True, choices=ROLES)
    reset = commands.add_parser("reset-password", help="set a new password, clear any lockout and end sessions")
    reset.add_argument("--username", required=True)
    commands.add_parser("audit-checkpoint", help="print a verified audit head for independent storage")
    args = parser.parse_args(argv)
    if args.command == "audit-checkpoint":
        settings = Settings.from_env()
        if not settings.db_path.is_file():
            print("No audit database found.", file=sys.stderr)
            return 1
        db = connect(settings.db_path)
        try:
            db.execute("BEGIN")
            if not AuditRepository(db).verify_chain()["ok"]:
                print("Audit verification failed.", file=sys.stderr)
                return 1
            head = db.execute("SELECT id, hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
            if head is None:
                print("No audit events yet.", file=sys.stderr)
                return 1
            print(json.dumps(dict(head)))
            return 0
        finally:
            db.close()

    password = _read_password()
    if password is None:
        return 1

    settings = Settings.from_env()
    init_db(settings)
    conn = connect(settings.db_path)
    try:
        service = UserService(conn)
        if args.command == "create-user":
            user = service.create_user(username=args.username, password=password, role=args.role, via="cli")
            print(f"Created {user['role']} '{user['username']}'.")
        else:
            user = service.reset_password(username=args.username, password=password, via="cli")
            print(f"Password reset for '{user['username']}'.")
    except AppError as error:
        return _report(error)
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
