"""SQLite access layer: hardened connection settings, schema and explicit transactions.

All SQL in the application is static and parameterised (``?`` / ``:name`` placeholders) -
user input is never concatenated into a query (fix for SQL injection, OWASP A03).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS companies (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    nip           TEXT NOT NULL UNIQUE,
    address       TEXT NOT NULL,
    bank_account  TEXT,
    logo_png      BLOB,
    created_at    TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS users (
    id             TEXT PRIMARY KEY,
    username       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name      TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    is_active      INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at     TEXT NOT NULL
) STRICT;

-- Tenant assignment: an accountant may access only the companies listed here.
CREATE TABLE IF NOT EXISTS user_companies (
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    company_id  TEXT NOT NULL REFERENCES companies (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, company_id)
) STRICT;

CREATE TABLE IF NOT EXISTS invoices (
    id                  TEXT PRIMARY KEY,
    company_id          TEXT NOT NULL REFERENCES companies (id),
    number              TEXT NOT NULL,
    period              TEXT NOT NULL,
    seq                 INTEGER NOT NULL CHECK (seq > 0),
    issue_date          TEXT NOT NULL,
    sale_date           TEXT NOT NULL,
    due_date            TEXT NOT NULL,
    payment_method      TEXT NOT NULL,
    buyer_name          TEXT NOT NULL,
    buyer_nip           TEXT,
    buyer_address       TEXT NOT NULL,
    notes               TEXT,
    vat_exemption_basis TEXT,
    currency            TEXT NOT NULL DEFAULT 'PLN',
    total_net_grosze    INTEGER NOT NULL,
    total_vat_grosze    INTEGER NOT NULL,
    total_gross_grosze  INTEGER NOT NULL,
    pdf_file            TEXT NOT NULL,
    pdf_sha256          TEXT NOT NULL,
    created_by          TEXT NOT NULL REFERENCES users (id),
    created_at          TEXT NOT NULL,
    UNIQUE (company_id, number),
    UNIQUE (company_id, period, seq)
) STRICT;

CREATE INDEX IF NOT EXISTS ix_invoices_company_created ON invoices (company_id, created_at);
CREATE INDEX IF NOT EXISTS ix_invoices_company_issue ON invoices (company_id, issue_date);

-- Queue and result of sending an invoice to KSeF. The exact XML is stored, because KSeF
-- identifies a document by its SHA-256: a retry must send the very same bytes.
CREATE TABLE IF NOT EXISTS ksef_submissions (
    invoice_id       TEXT PRIMARY KEY REFERENCES invoices (id) ON DELETE CASCADE,
    environment      TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'accepted', 'rejected')),
    xml              BLOB NOT NULL,
    session_ref      TEXT,
    invoice_ref      TEXT,
    ksef_number      TEXT,
    upo              BLOB,
    last_error       TEXT,
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_attempt_at  TEXT NOT NULL,
    requested_by     TEXT NOT NULL REFERENCES users (id),
    updated_at       TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS invoice_items (
    invoice_id             TEXT NOT NULL REFERENCES invoices (id) ON DELETE CASCADE,
    position               INTEGER NOT NULL CHECK (position > 0),
    description            TEXT NOT NULL,
    quantity               TEXT NOT NULL,
    unit                   TEXT NOT NULL,
    unit_price_net_grosze  INTEGER NOT NULL,
    vat_rate               TEXT NOT NULL,
    net_grosze             INTEGER NOT NULL,
    PRIMARY KEY (invoice_id, position)
) STRICT;

-- Logged-out (revoked) access tokens, kept until they would expire anyway.
CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti         TEXT PRIMARY KEY,
    expires_at  INTEGER NOT NULL
) STRICT;
"""


def connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=5.0, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    # Hardening: do not run SQL functions embedded in a (possibly tampered) schema and
    # overwrite deleted content with zeros (personal data does not linger in free pages).
    conn.execute("PRAGMA trusted_schema = OFF")
    conn.execute("PRAGMA secure_delete = ON")
    return conn


def init_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(connect(path)) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        _migrate(conn)


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns introduced after the first release to databases created before it."""
    with transaction(conn, immediate=True):
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(invoices)")}
        if "vat_exemption_basis" not in columns:
            conn.execute("ALTER TABLE invoices ADD COLUMN vat_exemption_basis TEXT")


@contextmanager
def transaction(conn: sqlite3.Connection, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
    """Explicit transaction. ``immediate=True`` takes the write lock up-front, which makes
    read-then-write sequences (e.g. allocating the next invoice number) race-free."""
    conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")
