"""Liveness/readiness probes for the load balancer and the orchestrator."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from app.deps import DbConn

router = APIRouter(tags=["health"])


@router.get("/health", summary="Liveness probe")
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready", summary="Readiness probe (database reachable)")
def ready(conn: DbConn) -> dict[str, str]:
    try:
        conn.execute("SELECT 1").fetchone()
    except Exception:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="not ready") from None
    return {"status": "ready"}
