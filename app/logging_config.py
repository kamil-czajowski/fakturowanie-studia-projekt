"""Structured JSON logging with request correlation and dedicated security events.

* every line is a single ASCII-only JSON object (CloudWatch / Loki friendly) - the
  encoding neutralises log injection (CR/LF or Unicode line separators in user input
  cannot forge new log lines);
* the request id is propagated through a context variable;
* security events (failed logins, denied access, rejected uploads...) go to the
  ``invoice.security`` logger so they can be routed to a SIEM and alerted on;
* never log secrets, tokens, passwords or invoice contents (PII) - only identifiers.
"""

from __future__ import annotations

import json
import logging
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")

# Standard LogRecord attributes plus uvicorn's ANSI-coloured duplicate of the message.
_RESERVED_ATTRS = frozenset(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime", "color_message"}

security_logger = logging.getLogger("invoice.security")
audit_logger = logging.getLogger("invoice.audit")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "request_id": request_id_var.get(),
        }
        for key, value in vars(record).items():
            if key not in _RESERVED_ATTRS and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        # ensure_ascii: also escapes U+2028/U+2029/U+0085, which some log readers treat as line
        # breaks - a request path containing them must not be able to forge extra log lines.
        return json.dumps(payload, ensure_ascii=True, default=str)


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    for name in ("uvicorn", "uvicorn.error"):
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers.clear()
        uvicorn_logger.propagate = True
    # Access lines are emitted by RequestContextMiddleware (without query strings, which
    # may carry personal data such as buyer names used in searches).
    logging.getLogger("uvicorn.access").disabled = True


def security_event(event: str, *, level: int = logging.WARNING, **fields: Any) -> None:
    """Emit a security-relevant event (authentication, authorization, input rejection)."""
    security_logger.log(level, event, extra={"event": event, **fields})


def audit_event(event: str, **fields: Any) -> None:
    """Emit an audit trail entry (who issued / downloaded which invoice)."""
    audit_logger.info(event, extra={"event": event, **fields})
