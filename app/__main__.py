"""Command line entry point (also the container ENTRYPOINT).

    python -m app                    # serve (default)
    python -m app healthcheck        # used by the Docker HEALTHCHECK (no curl in distroless)
    python -m app init-db
    python -m app create-company --name ... --nip ... --address-line ... [--bank-account ...]
    python -m app create-user --username ... --full-name ... [--password-stdin]
    python -m app assign --username ... --nip ...
    python -m app seed-demo          # non-production only, uses INVOICE_DEMO_PASSWORD
    python -m app ksef-worker [--once]  # sends queued invoices, needs INVOICE_KSEF_ENV=test

Passwords are never accepted as command-line arguments (they would end up in shell
history and in the process list) - they are read with getpass or from stdin.
"""

from __future__ import annotations

import argparse
import getpass
import http.client
import os
import sqlite3
import sys
import uuid
from collections.abc import Sequence
from contextlib import closing

from app.config import MIN_PASSWORD_LENGTH, WorkerSettings, get_settings


def _serve() -> int:
    import uvicorn

    from app.logging_config import configure_logging

    settings = get_settings()
    configure_logging(settings.log_level)
    # No `limit_concurrency`: uvicorn counts idle, half-open connections against it, so 200
    # slow sockets (slowloris) would turn every legitimate request into a 503. uvicorn has
    # no header-read timeout either - in every deployment it sits behind a buffering proxy
    # (AWS ALB) that only forwards complete requests; locally it listens on 127.0.0.1.
    uvicorn.run(
        "app.main:create_app",
        factory=True,
        host=settings.host,
        port=settings.port,
        proxy_headers=True,
        forwarded_allow_ips=settings.forwarded_allow_ips,
        server_header=False,
        log_config=None,
        access_log=False,
        timeout_keep_alive=5,
        timeout_graceful_shutdown=10,
        h11_max_incomplete_event_size=16 * 1024,
    )
    return 0


def _healthcheck() -> int:
    port = int(os.environ.get("INVOICE_PORT", "8000"))
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", "/health")
        healthy = connection.getresponse().status == 200
    except OSError:
        healthy = False
    finally:
        connection.close()
    return 0 if healthy else 1


def _ksef_worker(*, once: bool) -> int:
    from app.ksef.worker import run_worker

    return run_worker(WorkerSettings(), once=once)


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Password: ")
        if getpass.getpass("Repeat password: ") != password:
            raise SystemExit("Passwords do not match")
    if not MIN_PASSWORD_LENGTH <= len(password) <= 128:
        raise SystemExit(f"Password must be {MIN_PASSWORD_LENGTH}-128 characters long")
    return password


def _manage(args: argparse.Namespace) -> int:
    from app import repositories as repo
    from app.db import connect, init_db, transaction
    from app.schemas import (
        validate_address,
        validate_iban_pl,
        validate_nip,
        validate_single_line,
        validate_username,
    )
    from app.security.passwords import hash_password

    settings = get_settings()
    init_db(settings.database_path)
    if args.command == "init-db":
        print("Database initialised")
        return 0

    with closing(connect(settings.database_path)) as conn:
        if args.command == "create-company":
            company_id = str(uuid.uuid4())
            with transaction(conn):
                # The same validators as the API: data typed into the CLI ends up on invoices.
                repo.create_company(
                    conn,
                    company_id=company_id,
                    name=validate_single_line(args.name),
                    nip=validate_nip(args.nip),
                    address=validate_address("\n".join(line.strip() for line in args.address_line)),
                    bank_account=validate_iban_pl(args.bank_account) if args.bank_account else None,
                )
            print(f"Company created: {company_id}")
        elif args.command == "create-user":
            username = validate_username(args.username)
            full_name = validate_single_line(args.full_name)
            password = _read_password(args.password_stdin)
            user_id = str(uuid.uuid4())
            with transaction(conn):
                repo.create_user(
                    conn,
                    user_id=user_id,
                    username=username,
                    full_name=full_name,
                    password_hash=hash_password(password),
                )
            print(f"User created: {user_id}")
        elif args.command == "assign":
            user = repo.get_user_by_username(conn, args.username)
            company = repo.get_company_by_nip(conn, validate_nip(args.nip))
            if user is None or company is None:
                raise SystemExit("Unknown user or company")
            with transaction(conn):
                repo.assign_user_to_company(conn, user["id"], company["id"])
            print(f"{args.username} assigned to {company['name']}")
        elif args.command == "seed-demo":
            from app.seed import seed_demo
            from app.services.pdf import InvoicePdfRenderer
            from app.services.storage import InvoiceStorage

            if settings.app_env == "production" or settings.demo_password is None:
                raise SystemExit("seed-demo requires a non-production environment and INVOICE_DEMO_PASSWORD")
            seeded = seed_demo(
                conn,
                password=settings.demo_password.get_secret_value(),
                storage=InvoiceStorage(settings.storage_dir),
                renderer=InvoicePdfRenderer(),
                random_nips=settings.ksef_enabled,
            )
            print("Demo data created" if seeded else "Database already contains users - skipped")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app", description="Invoice Service")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="run the HTTP server (default)")
    sub.add_parser("healthcheck", help="exit 0 if the local server is healthy")
    sub.add_parser("init-db", help="create the database schema")
    company = sub.add_parser("create-company", help="register a company (tenant)")
    company.add_argument("--name", required=True)
    company.add_argument("--nip", required=True)
    company.add_argument("--address-line", required=True, action="append", help="repeat for each line")
    company.add_argument("--bank-account")
    user = sub.add_parser("create-user", help="create an accountant account")
    user.add_argument("--username", required=True)
    user.add_argument("--full-name", required=True)
    user.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    assign = sub.add_parser("assign", help="grant an accountant access to a company")
    assign.add_argument("--username", required=True)
    assign.add_argument("--nip", required=True)
    sub.add_parser("seed-demo", help="create demo data (non-production only)")
    ksef = sub.add_parser("ksef-worker", help="send queued invoices to KSeF")
    ksef.add_argument("--once", action="store_true", help="process the queue once and exit")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    # Every file this process creates - database, WAL/SHM files, PDFs - is owner-only (0600),
    # whichever command created it first (serve or a management command).
    os.umask(0o077)
    args = build_parser().parse_args(argv)
    command = args.command or "serve"
    if command == "serve":
        return _serve()
    if command == "healthcheck":
        return _healthcheck()
    if command == "ksef-worker":
        return _ksef_worker(once=args.once)
    try:
        return _manage(args)
    except ValueError as exc:  # validation errors: a clear message instead of a traceback
        raise SystemExit(f"Invalid input: {exc}") from None
    except sqlite3.IntegrityError:
        raise SystemExit("Record already exists (duplicate username or NIP)") from None


if __name__ == "__main__":
    sys.exit(main())
