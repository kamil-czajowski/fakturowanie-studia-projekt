"""Data access functions.

Tenant isolation (fix for IDOR / Broken Object Level Authorization, OWASP A01) is enforced
*inside the queries*: every read of a company or an invoice joins ``user_companies`` on the
current user's id, so an object belonging to another company is indistinguishable from an
object that does not exist. The "check" and the "fetch" cannot get out of sync because they
are the same SQL statement.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- users ---


def get_user_by_username(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        "SELECT id, username, full_name, password_hash, is_active FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    return row


def get_user_by_id(conn: sqlite3.Connection, user_id: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        "SELECT id, username, full_name, is_active FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return row


def update_password_hash(conn: sqlite3.Connection, user_id: str, password_hash: str) -> None:
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user_id))


def create_user(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    username: str,
    full_name: str,
    password_hash: str,
) -> None:
    conn.execute(
        "INSERT INTO users (id, username, full_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, username, full_name, password_hash, utc_now_iso()),
    )


def count_users(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])


def assign_user_to_company(conn: sqlite3.Connection, user_id: str, company_id: str) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO user_companies (user_id, company_id) VALUES (?, ?)",
        (user_id, company_id),
    )


# ----------------------------------------------------------------------- companies ---


def create_company(
    conn: sqlite3.Connection,
    *,
    company_id: str,
    name: str,
    nip: str,
    address: str,
    bank_account: str | None,
) -> None:
    conn.execute(
        "INSERT INTO companies (id, name, nip, address, bank_account, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (company_id, name, nip, address, bank_account, utc_now_iso()),
    )


def get_company_by_nip(conn: sqlite3.Connection, nip: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute("SELECT id, name FROM companies WHERE nip = ?", (nip,)).fetchone()
    return row


def list_companies_for_user(conn: sqlite3.Connection, user_id: str) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT c.id, c.name, c.nip, c.address, c.bank_account, c.logo_png IS NOT NULL AS has_logo "
        "FROM companies AS c "
        "JOIN user_companies AS uc ON uc.company_id = c.id "
        "WHERE uc.user_id = ? ORDER BY c.name",
        (user_id,),
    ).fetchall()


def get_company_for_user(conn: sqlite3.Connection, company_id: str, user_id: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        "SELECT c.id, c.name, c.nip, c.address, c.bank_account, c.logo_png IS NOT NULL AS has_logo "
        "FROM companies AS c "
        "JOIN user_companies AS uc ON uc.company_id = c.id "
        "WHERE c.id = ? AND uc.user_id = ?",
        (company_id, user_id),
    ).fetchone()
    return row


def company_exists(conn: sqlite3.Connection, company_id: str) -> bool:
    return conn.execute("SELECT 1 FROM companies WHERE id = ?", (company_id,)).fetchone() is not None


def get_company_logo(conn: sqlite3.Connection, company_id: str) -> bytes | None:
    row = conn.execute("SELECT logo_png FROM companies WHERE id = ?", (company_id,)).fetchone()
    return bytes(row["logo_png"]) if row and row["logo_png"] is not None else None


def set_company_logo(conn: sqlite3.Connection, company_id: str, logo_png: bytes | None) -> None:
    conn.execute("UPDATE companies SET logo_png = ? WHERE id = ?", (logo_png, company_id))


# ------------------------------------------------------------------------ invoices ---


def next_invoice_seq(conn: sqlite3.Connection, company_id: str, period: str) -> int:
    """Next number in the company's monthly sequence. Call inside ``transaction(immediate=True)``."""
    row = conn.execute(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM invoices WHERE company_id = ? AND period = ?",
        (company_id, period),
    ).fetchone()
    return int(row[0])


def latest_issue_date(conn: sqlite3.Connection, company_id: str) -> str | None:
    """Issue date (ISO) of the company's most recent invoice. Call inside the write transaction."""
    row = conn.execute("SELECT MAX(issue_date) FROM invoices WHERE company_id = ?", (company_id,)).fetchone()
    return str(row[0]) if row[0] is not None else None


def insert_invoice(conn: sqlite3.Connection, invoice: dict[str, Any]) -> None:
    conn.execute(
        "INSERT INTO invoices (id, company_id, number, period, seq, issue_date, sale_date, due_date, "
        "payment_method, buyer_name, buyer_nip, buyer_address, notes, vat_exemption_basis, currency, "
        "total_net_grosze, total_vat_grosze, total_gross_grosze, pdf_file, pdf_sha256, "
        "created_by, created_at) "
        "VALUES (:id, :company_id, :number, :period, :seq, :issue_date, :sale_date, :due_date, "
        ":payment_method, :buyer_name, :buyer_nip, :buyer_address, :notes, :vat_exemption_basis, :currency, "
        ":total_net_grosze, :total_vat_grosze, :total_gross_grosze, :pdf_file, :pdf_sha256, "
        ":created_by, :created_at)",
        invoice,
    )


def insert_invoice_items(conn: sqlite3.Connection, items: Sequence[dict[str, Any]]) -> None:
    conn.executemany(
        "INSERT INTO invoice_items (invoice_id, position, description, quantity, unit, "
        "unit_price_net_grosze, vat_rate, net_grosze) VALUES (:invoice_id, :position, "
        ":description, :quantity, :unit, :unit_price_net_grosze, :vat_rate, :net_grosze)",
        items,
    )


def get_invoice_for_user(conn: sqlite3.Connection, invoice_id: str, user_id: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        "SELECT i.id, i.company_id, c.name AS company_name, i.number, i.issue_date, i.sale_date, "
        "i.due_date, i.payment_method, i.buyer_name, i.buyer_nip, i.buyer_address, i.notes, "
        "i.vat_exemption_basis, "
        "i.currency, i.total_net_grosze, i.total_vat_grosze, i.total_gross_grosze, "
        "i.pdf_file, i.pdf_sha256, i.created_at "
        "FROM invoices AS i "
        "JOIN companies AS c ON c.id = i.company_id "
        "JOIN user_companies AS uc ON uc.company_id = i.company_id "
        "WHERE i.id = ? AND uc.user_id = ?",
        (invoice_id, user_id),
    ).fetchone()
    return row


def invoice_exists(conn: sqlite3.Connection, invoice_id: str) -> bool:
    """Unscoped existence check - used ONLY to log cross-tenant access attempts."""
    return conn.execute("SELECT 1 FROM invoices WHERE id = ?", (invoice_id,)).fetchone() is not None


def get_invoice_items(conn: sqlite3.Connection, invoice_id: str) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT position, description, quantity, unit, unit_price_net_grosze, vat_rate, net_grosze "
        "FROM invoice_items WHERE invoice_id = ? ORDER BY position",
        (invoice_id,),
    ).fetchall()


def like_pattern(term: str | None) -> str | None:
    """Turn a user search term into a LIKE pattern with wildcards escaped (``!`` is the escape)."""
    if not term:
        return None
    escaped = term.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    return f"%{escaped}%"


def list_invoices_for_user(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    company_id: str | None,
    search: str | None,
    limit: int,
    offset: int,
) -> tuple[list[sqlite3.Row], int]:
    params = {
        "user_id": user_id,
        "company_id": company_id,
        "pattern": like_pattern(search),
        "limit": limit,
        "offset": offset,
    }
    total_row = conn.execute(
        "SELECT COUNT(*) "
        "FROM invoices AS i "
        "JOIN companies AS c ON c.id = i.company_id "
        "JOIN user_companies AS uc ON uc.company_id = i.company_id "
        "WHERE uc.user_id = :user_id "
        "AND (:company_id IS NULL OR i.company_id = :company_id) "
        "AND (:pattern IS NULL OR i.buyer_name LIKE :pattern ESCAPE '!' "
        "OR i.number LIKE :pattern ESCAPE '!') ",
        params,
    ).fetchone()
    total = int(total_row[0])
    rows = conn.execute(
        "SELECT i.id, i.company_id, c.name AS company_name, i.number, i.issue_date, i.sale_date, "
        "i.due_date, i.payment_method, i.buyer_name, i.buyer_nip, i.buyer_address, i.notes, "
        "i.currency, i.total_net_grosze, i.total_vat_grosze, i.total_gross_grosze, "
        "i.pdf_file, i.pdf_sha256, i.created_at "
        "FROM invoices AS i "
        "JOIN companies AS c ON c.id = i.company_id "
        "JOIN user_companies AS uc ON uc.company_id = i.company_id "
        "WHERE uc.user_id = :user_id "
        "AND (:company_id IS NULL OR i.company_id = :company_id) "
        "AND (:pattern IS NULL OR i.buyer_name LIKE :pattern ESCAPE '!' "
        "OR i.number LIKE :pattern ESCAPE '!') "
        "ORDER BY i.created_at DESC, i.number DESC LIMIT :limit OFFSET :offset",
        params,
    ).fetchall()
    return rows, total


# ------------------------------------------------------------------ revoked tokens ---


def revoke_token(conn: sqlite3.Connection, jti: str, expires_at: int) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)",
        (jti, expires_at),
    )


def is_token_revoked(conn: sqlite3.Connection, jti: str) -> bool:
    return conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)).fetchone() is not None


def purge_expired_tokens(conn: sqlite3.Connection, now: int) -> None:
    conn.execute("DELETE FROM revoked_tokens WHERE expires_at < ?", (now,))


# ---------------------------------------------------------------- KSeF submissions ---

_KSEF_SELECT = (
    "SELECT s.invoice_id, s.environment, s.status, s.xml, s.session_ref, s.invoice_ref, s.ksef_number, "
    "s.upo, s.last_error, s.attempts, s.updated_at, i.number, i.issue_date, c.nip "
    "FROM ksef_submissions AS s "
    "JOIN invoices AS i ON i.id = s.invoice_id "
    "JOIN companies AS c ON c.id = i.company_id "
)


def get_ksef_submission_for_user(
    conn: sqlite3.Connection, invoice_id: str, user_id: str
) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        _KSEF_SELECT + "JOIN user_companies AS uc ON uc.company_id = i.company_id "
        "WHERE s.invoice_id = ? AND uc.user_id = ?",
        (invoice_id, user_id),
    ).fetchone()
    return row


def get_ksef_submission(conn: sqlite3.Connection, invoice_id: str) -> sqlite3.Row | None:
    """Unscoped - for the KSeF worker and for use after the caller's access was verified."""
    row: sqlite3.Row | None = conn.execute(_KSEF_SELECT + "WHERE s.invoice_id = ?", (invoice_id,)).fetchone()
    return row


def queue_ksef_submission(
    conn: sqlite3.Connection, *, invoice_id: str, environment: str, xml: bytes, user_id: str
) -> None:
    """Add a document to the queue; a previously rejected one starts over with the new XML."""
    now = utc_now_iso()
    conn.execute(
        "INSERT OR REPLACE INTO ksef_submissions "
        "(invoice_id, environment, status, xml, next_attempt_at, requested_by, updated_at) "
        "VALUES (?, ?, 'pending', ?, ?, ?, ?)",
        (invoice_id, environment, xml, now, user_id, now),
    )


def due_ksef_submissions(conn: sqlite3.Connection, environment: str) -> list[sqlite3.Row]:
    """Documents waiting to be sent, waiting for a result, or accepted but without a UPO yet."""
    return conn.execute(
        "SELECT s.invoice_id, c.nip "
        "FROM ksef_submissions AS s "
        "JOIN invoices AS i ON i.id = s.invoice_id "
        "JOIN companies AS c ON c.id = i.company_id "
        "WHERE s.environment = ? AND s.next_attempt_at <= ? "
        "AND (s.status IN ('pending', 'sent') OR (s.status = 'accepted' AND s.upo IS NULL)) "
        "ORDER BY c.nip, i.period, i.seq LIMIT 500",
        (environment, utc_now_iso()),
    ).fetchall()


def mark_ksef_sent(conn: sqlite3.Connection, invoice_id: str, session_ref: str, invoice_ref: str) -> None:
    conn.execute(
        "UPDATE ksef_submissions SET status = 'sent', session_ref = ?, invoice_ref = ?, "
        "last_error = NULL, updated_at = ? WHERE invoice_id = ?",
        (session_ref, invoice_ref, utc_now_iso(), invoice_id),
    )


def mark_ksef_accepted(conn: sqlite3.Connection, invoice_id: str, session_ref: str, ksef_number: str) -> None:
    conn.execute(
        "UPDATE ksef_submissions SET status = 'accepted', session_ref = ?, ksef_number = ?, "
        "last_error = NULL, updated_at = ? WHERE invoice_id = ?",
        (session_ref, ksef_number, utc_now_iso(), invoice_id),
    )


def mark_ksef_rejected(conn: sqlite3.Connection, invoice_id: str, error: str) -> None:
    conn.execute(
        "UPDATE ksef_submissions SET status = 'rejected', last_error = ?, updated_at = ? "
        "WHERE invoice_id = ?",
        (error, utc_now_iso(), invoice_id),
    )


def mark_ksef_unsent(conn: sqlite3.Connection, invoice_id: str) -> None:
    """KSeF gave up on the document for internal reasons - it has to be sent again."""
    conn.execute(
        "UPDATE ksef_submissions SET status = 'pending', session_ref = NULL, invoice_ref = NULL, "
        "updated_at = ? WHERE invoice_id = ?",
        (utc_now_iso(), invoice_id),
    )


def postpone_ksef_submission(
    conn: sqlite3.Connection, invoice_id: str, *, error: str, next_attempt_at: str
) -> None:
    conn.execute(
        "UPDATE ksef_submissions SET attempts = attempts + 1, last_error = ?, next_attempt_at = ?, "
        "updated_at = ? WHERE invoice_id = ?",
        (error, next_attempt_at, utc_now_iso(), invoice_id),
    )


def save_ksef_upo(conn: sqlite3.Connection, invoice_id: str, upo: bytes) -> None:
    conn.execute(
        "UPDATE ksef_submissions SET upo = ?, last_error = NULL, updated_at = ? WHERE invoice_id = ?",
        (upo, utc_now_iso(), invoice_id),
    )
