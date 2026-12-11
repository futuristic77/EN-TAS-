from __future__ import annotations

import argparse
import sys

from app.core.database import SessionLocal
from app.services.network_service import bootstrap_primary_admin


def main() -> int:
    parser = argparse.ArgumentParser(description="EN-TAS API administration CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    boot = sub.add_parser("bootstrap-admin", help="Create the single primary administrator account atomically.")
    boot.add_argument("--email", required=True)
    boot.add_argument("--display-name", required=True)
    boot.add_argument("--password", required=True)

    args = parser.parse_args()
    if args.command == "bootstrap-admin":
        with SessionLocal() as db:
            user, _ = bootstrap_primary_admin(
                db,
                email=args.email,
                display_name=args.display_name,
                password=args.password,
                require_token=False,
            )
            print(f"Bootstrapped primary administrator: {user.email} (id={user.id})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
