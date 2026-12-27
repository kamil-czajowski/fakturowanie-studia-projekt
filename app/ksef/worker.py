"""KSeF worker: a separate process that sends queued invoices and collects the results.

    pending --send--> sent --status 200--> accepted (KSeF number, then UPO)
                           --status 4xx--> rejected (can be queued again by the user)

Every step is written to the database as soon as it is known, so the worker can be stopped at
any moment. If it dies after KSeF received an invoice but before that was recorded, the retry
is reported as a duplicate (440); the original document is then downloaded and, when its digest
matches ours, adopted as the result. An invoice is therefore never registered twice.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import signal
import sqlite3
import threading
from collections.abc import Sequence
from contextlib import closing
from datetime import UTC, datetime, timedelta
from itertools import groupby

from app import repositories as repo
from app.config import WorkerSettings
from app.db import connect, init_db
from app.ksef.client import InvoiceStatus, KsefClient, KsefError, KsefSession
from app.logging_config import audit_event, configure_logging

logger = logging.getLogger("invoice.ksef")

QUEUE_INTERVAL_SECONDS = 5.0
STATUS_POLLS = 20
STATUS_INTERVAL_SECONDS = 1.5
RETRY_BASE_SECONDS = 15
RETRY_MAX_SECONDS = 3600

_STATUS_ACCEPTED = 200
_STATUS_DUPLICATE = 440
_STATUS_INTERNAL_FAILURES = frozenset({405, 500, 550})  # cancelled by KSeF, safe to send again

# A response that lacks an expected field is treated like any other failed call.
_FAILURES = (KsefError, KeyError, TypeError, ValueError)


class KsefWorker:
    def __init__(self, conn: sqlite3.Connection, client: KsefClient, environment: str) -> None:
        self._conn = conn
        self._client = client
        self._environment = environment

    def run_once(self) -> int:
        """Process everything that is due; returns the number of documents handled."""
        due = repo.due_ksef_submissions(self._conn, self._environment)
        for nip, rows in groupby(due, key=lambda row: str(row["nip"])):
            invoice_ids = [str(row["invoice_id"]) for row in rows]
            try:
                with self._client.login(nip) as session:
                    self._send(session, invoice_ids)
                    self._collect(session, invoice_ids)
            except _FAILURES as exc:
                # One company's failure must not hold up the others.
                self._postpone(invoice_ids, exc)
        return len(due)

    def _row(self, invoice_id: str) -> sqlite3.Row:
        row = repo.get_ksef_submission(self._conn, invoice_id)
        if row is None:
            raise KsefError("submission disappeared from the queue")
        return row

    # ------------------------------------------------------------------------ send ---

    def _send(self, session: KsefSession, invoice_ids: Sequence[str]) -> None:
        pending = [row for row in map(self._row, invoice_ids) if row["status"] == "pending"]
        if not pending:
            return
        batch = session.open_batch()
        try:
            for row in pending:
                try:
                    invoice_ref = batch.send(row["xml"])
                except KsefError as exc:
                    if not exc.permanent:
                        raise
                    self._reject(row["invoice_id"], str(exc))
                else:
                    repo.mark_ksef_sent(self._conn, row["invoice_id"], batch.reference, invoice_ref)
        finally:
            try:
                batch.close()
            except KsefError as exc:  # KSeF closes abandoned sessions by itself after 12 hours
                logger.warning("ksef_session_not_closed", extra={"reason": str(exc)})

    # --------------------------------------------------------------------- collect ---

    def _collect(self, session: KsefSession, invoice_ids: Sequence[str]) -> None:
        waiting = [i for i in invoice_ids if self._row(i)["status"] in ("sent", "accepted")]
        for _ in range(STATUS_POLLS):
            waiting = [invoice_id for invoice_id in waiting if not self._collect_safely(session, invoice_id)]
            if not waiting:
                return
            self._client.sleep(STATUS_INTERVAL_SECONDS)
        self._postpone(waiting, KsefError("KSeF is still processing the invoice"))

    def _collect_safely(self, session: KsefSession, invoice_id: str) -> bool:
        """A document KSeF keeps answering with an error must not block the ones after it."""
        try:
            return self._collect_one(session, invoice_id)
        except _FAILURES as exc:
            if isinstance(exc, KsefError) and not exc.permanent:
                raise  # outage or rate limit: pointless to continue with the next one
            self._postpone([invoice_id], exc)
            return True

    def _collect_one(self, session: KsefSession, invoice_id: str) -> bool:
        """Returns True when there is nothing left to wait for in this round."""
        row = self._row(invoice_id)
        if row["status"] == "sent":
            status = session.invoice_status(row["session_ref"], row["invoice_ref"])
            if status.code < _STATUS_ACCEPTED:
                return False
            if not self._record_result(session, row, status):
                return True
            row = self._row(invoice_id)
        repo.save_ksef_upo(
            self._conn, invoice_id, session.download_upo(row["session_ref"], row["ksef_number"])
        )
        return True

    def _record_result(self, session: KsefSession, row: sqlite3.Row, status: InvoiceStatus) -> bool:
        """Store the final status; returns True if the invoice is registered in KSeF."""
        invoice_id = row["invoice_id"]
        if status.code == _STATUS_ACCEPTED and status.ksef_number:
            number, session_ref = status.ksef_number, row["session_ref"]
        elif status.code in _STATUS_INTERNAL_FAILURES:
            repo.mark_ksef_unsent(self._conn, invoice_id)
            self._postpone([invoice_id], KsefError(status.description))
            return False
        elif (
            status.code == _STATUS_DUPLICATE
            and status.original_ksef_number
            and status.original_session_ref
            and self._is_same_document(session, row["xml"], status.original_ksef_number)
        ):
            number, session_ref = status.original_ksef_number, status.original_session_ref
        else:
            self._reject(invoice_id, status.description)
            return False
        repo.mark_ksef_accepted(self._conn, invoice_id, session_ref, number)
        audit_event("ksef.accepted", invoice_id=invoice_id, ksef_number=number, environment=self._environment)
        return True

    @staticmethod
    def _is_same_document(session: KsefSession, xml: bytes, ksef_number: str) -> bool:
        original = hashlib.sha256(session.download_invoice(ksef_number)).digest()
        return hmac.compare_digest(original, hashlib.sha256(xml).digest())

    # --------------------------------------------------------------------- failures ---

    def _reject(self, invoice_id: str, reason: str) -> None:
        repo.mark_ksef_rejected(self._conn, invoice_id, reason)
        # The reason may quote invoice data, so it goes to the database, not to the log.
        audit_event("ksef.rejected", invoice_id=invoice_id, environment=self._environment)

    def _postpone(self, invoice_ids: Sequence[str], exc: Exception) -> None:
        known = isinstance(exc, KsefError)
        reason = str(exc) if known else "unexpected KSeF response"
        retry_after = exc.retry_after if isinstance(exc, KsefError) else 0
        for invoice_id in invoice_ids:
            row = self._row(invoice_id)
            if row["status"] == "rejected" or (row["status"] == "accepted" and row["upo"] is not None):
                continue  # finished before the failure
            delay = min(RETRY_BASE_SECONDS * 2 ** min(row["attempts"], 10), RETRY_MAX_SECONDS)
            next_attempt = datetime.now(UTC) + timedelta(seconds=max(delay, retry_after))
            repo.postpone_ksef_submission(
                self._conn,
                invoice_id,
                error=reason,
                next_attempt_at=next_attempt.isoformat(timespec="seconds"),
            )
            logger.warning(
                "ksef_postponed",
                extra={"invoice_id": invoice_id, "error_type": type(exc).__name__, "retry_in": delay},
            )


def run_worker(settings: WorkerSettings, *, once: bool = False) -> int:
    configure_logging(settings.log_level)
    logging.getLogger("httpx2").setLevel(logging.WARNING)  # one line per status poll otherwise
    if not settings.ksef_enabled:
        raise SystemExit("KSeF integration is disabled - set INVOICE_KSEF_ENV=test")
    init_db(settings.database_path)

    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())

    client = KsefClient(settings.ksef_env, sleep=stop.wait)
    with closing(client), closing(connect(settings.database_path)) as conn:
        worker = KsefWorker(conn, client, settings.ksef_env)
        logger.info("ksef_worker_started", extra={"environment": settings.ksef_env})
        while True:
            worker.run_once()
            if once or stop.wait(QUEUE_INTERVAL_SECONDS):
                return 0
