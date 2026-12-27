"""The Grafana dashboard is built from the application's log events - keep the two in sync.

A renamed security event (e.g. ``authz.denied``) would silently turn its panel into a
permanent, reassuring "0". These tests fail instead.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "monitoring" / "grafana" / "dashboards" / "invoice-service.json"
DATASOURCES = ROOT / "monitoring" / "grafana" / "provisioning" / "datasources" / "loki.yaml"

_EVENT_CALL = re.compile(r"(?:security_event|audit_event)\(\s*\"([a-z_.]+)\"")
_LOGGER = re.compile(r"getLogger\(\"([a-z_.]+)\"\)")
_DASHBOARD_EVENT = re.compile(r"event\s*(?:=|!=|=~)\s*\"([^\"]+)\"")
_DASHBOARD_LOGGER = re.compile(r"logger=\"([^\"]+)\"")


def _app_source() -> str:
    return "\n".join(path.read_text(encoding="utf-8") for path in (ROOT / "app").rglob("*.py"))


def _queries() -> list[str]:
    dashboard = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    return [target["expr"] for panel in dashboard["panels"] for target in panel.get("targets", [])]


def test_dashboard_is_valid_and_uses_the_provisioned_datasource() -> None:
    dashboard = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    assert dashboard["uid"] == "invoice-service"
    assert "uid: loki" in DATASOURCES.read_text(encoding="utf-8")
    for panel in dashboard["panels"]:
        if "targets" in panel:
            assert panel["datasource"] == {"type": "loki", "uid": "loki"}, panel["title"]
    ids = [panel["id"] for panel in dashboard["panels"]]
    assert len(ids) == len(set(ids))


def test_every_event_on_the_dashboard_is_emitted_by_the_application() -> None:
    emitted = set(_EVENT_CALL.findall(_app_source()))
    assert {"authz.denied", "invoice.issued", "invoice.downloaded"} <= emitted
    used: set[str] = set()
    for expr in _queries():
        for value in _DASHBOARD_EVENT.findall(expr):
            used.update(part.replace("\\\\.", ".").replace("\\.", ".") for part in value.split("|"))
    assert used, "no event filters found in the dashboard"
    assert used <= emitted, f"dashboard filters on events the app never emits: {sorted(used - emitted)}"


def test_every_logger_on_the_dashboard_exists() -> None:
    loggers = set(_LOGGER.findall(_app_source()))
    used = {name for expr in _queries() for name in _DASHBOARD_LOGGER.findall(expr)}
    assert used == {"invoice.access", "invoice.audit", "invoice.security"}
    assert used <= loggers


@pytest.mark.parametrize("field", ["path", "status", "duration_ms", "client_ip"])
def test_access_log_fields_used_by_the_dashboard_exist(field: str) -> None:
    middleware = (ROOT / "app" / "security" / "middleware.py").read_text(encoding="utf-8")
    assert f'"{field}"' in middleware
