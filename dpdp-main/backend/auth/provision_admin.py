r"""Controlled interactive CLI utility for provisioning ADMIN accounts (never exposed via HTTP).

Usage (Windows PowerShell):
    cd backend
    .\.venv\Scripts\python.exe -m auth.provision_admin
"""

import getpass
import sys

from auth.auth_service import AuthService, DuplicateEmailError


def main() -> int:
    """Interactively prompt for admin email and confirmed password via getpass."""
    if len(sys.argv) > 1:
        print(
            "Error: Command-line arguments are not accepted. Run interactively without arguments.",
            file=sys.stderr,
        )
        return 1

    email = input("Admin email: ").strip()
    if not email:
        print("Error: Admin email is required.", file=sys.stderr)
        return 1

    password = getpass.getpass("Admin password: ")
    confirm_password = getpass.getpass("Confirm admin password: ")

    if not password:
        print("Error: Admin password is required.", file=sys.stderr)
        return 1

    if password != confirm_password:
        print("Error: Passwords do not match.", file=sys.stderr)
        return 1

    service = AuthService()
    try:
        admin = service.provision_admin(email=email, password=password)
        print(f"Provisioned ADMIN account | user_id={admin.user_id} | status={admin.account_status}")
        return 0
    except DuplicateEmailError as exc:
        print(f"Rejected: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
