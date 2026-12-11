"""Administrator CLI for bootstrapping the initial OWNER or resetting a user's password.

Never creates default passwords and never logs passwords or password hashes.
"""
from __future__ import annotations

import argparse
import getpass
import sys

from apps.api import db

from .password import PasswordPolicyError
from .repository import (
    DuplicateUsernameError,
    OwnerAlreadyExistsError,
    UserNotFoundError,
)
from .service import AuthService


def _prompt_password(prompt: str = "Password (min 12 chars): ") -> str:
    first = getpass.getpass(prompt)
    confirm = getpass.getpass("Confirm password: ")
    if first != confirm:
        print("[ERROR] Passwords did not match.", file=sys.stderr)
        raise SystemExit(2)
    return first


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="MANTLE Enterprise initial OWNER bootstrap and password reset CLI."
    )
    parser.add_argument(
        "--username",
        required=True,
        help="Target administrator/user login username (e.g. sec-owner).",
    )
    parser.add_argument(
        "--display-name",
        default="Organization Owner",
        help="Display name when bootstrapping the initial OWNER.",
    )
    parser.add_argument(
        "--reset-password",
        action="store_true",
        help="Reset password for an existing username instead of creating the initial OWNER.",
    )
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password once from stdin (for automated tests/CI; never echoed).",
    )
    args = parser.parse_args(argv)

    db.init_db()
    service = AuthService()

    try:
        if args.password_stdin:
            secret_pw = sys.stdin.readline().rstrip("\r\n")
        else:
            secret_pw = _prompt_password()

        if args.reset_password:
            updated = service.reset_password_cli(
                username=args.username,
                new_password=secret_pw,
            )
            print(
                f"[OK] Password updated for user '{updated.username}' "
                f"(user_id={updated.user_id}, role={updated.role.value}). Prior sessions revoked."
            )
            return 0

        owner = service.bootstrap_first_owner(
            username=args.username,
            display_name=args.display_name,
            password=secret_pw,
        )
        print(
            f"[OK] Initial OWNER created: username='{owner.username}', "
            f"user_id={owner.user_id}, role={owner.role.value}."
        )
        return 0
    except (
        OwnerAlreadyExistsError,
        DuplicateUsernameError,
        UserNotFoundError,
        PasswordPolicyError,
    ) as exc:
        print(f"[REJECTED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
