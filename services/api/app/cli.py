from __future__ import annotations

import argparse
import sys

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.startup import run_migrations, verify_database_ready, wait_for_database
from app.services.network_service import bootstrap_primary_admin


def main() -> int:
    parser = argparse.ArgumentParser(description="EN-TAS API administration CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    mig = sub.add_parser("migrate", help="Wait for database availability and apply Alembic migrations.")
    mig.add_argument("--timeout", type=float, default=30.0)

    boot = sub.add_parser("bootstrap-admin", help="Create the single primary administrator account atomically.")
    boot.add_argument("--email", required=True)
    boot.add_argument("--display-name", required=True)
    boot.add_argument("--password", required=True)

    args = parser.parse_args()
    if args.command == "migrate":
        wait_for_database(settings.database_url, timeout_seconds=args.timeout)
        run_migrations(settings.database_url)
        verify_database_ready(settings.database_url)
        print("Alembic migrations applied and database schema verified.")
        return 0

    if args.command == "bootstrap-admin":
        wait_for_database(settings.database_url, timeout_seconds=15.0)
        if settings.environment.lower() == "development" and settings.database_url.startswith("sqlite"):
            run_migrations(settings.database_url)
        verify_database_ready(settings.database_url)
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
