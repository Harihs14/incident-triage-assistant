"""Mock tools. They only append to a local JSON 'outbox' so behaviour is inspectable."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

OUTBOX = Path(__file__).resolve().parent.parent / "traces" / "mock_outbox.jsonl"

SERVICE_OWNERS = {"auth": "identity-oncall", "payments": "payments-oncall", "db": "dba-oncall",
                  "search": "search-oncall", "notifications": "growth-eng", "api": "platform-oncall",
                  "edge": "platform-oncall", "security": "security-oncall", "incident": "incident-commander"}


def _emit(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    OUTBOX.parent.mkdir(exist_ok=True)
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool": tool, "args": args, "mock": True}
    with OUTBOX.open("a") as f:
        f.write(json.dumps(rec) + "\n")
    return {"ok": True, "ref": f"MOCK-{tool.upper()}-{abs(hash(json.dumps(args, sort_keys=True))) % 10000:04d}"}


def create_ticket(title: str, urgency: str, body: str, team: str) -> dict[str, Any]:
    return _emit("create_ticket", {"title": title, "urgency": urgency, "body": body, "team": team})


def link_to_incident(incident_id: str, report_id: str) -> dict[str, Any]:
    return _emit("link_to_incident", {"incident_id": incident_id, "report_id": report_id})


def add_note(report_id: str, note: str) -> dict[str, Any]:
    return _emit("add_note", {"report_id": report_id, "note": note})


def page_owner(team: str, summary: str, urgency: str) -> dict[str, Any]:
    return _emit("page_owner", {"team": team, "summary": summary, "urgency": urgency})


def request_rollback(deployment_id: str, reason: str) -> dict[str, Any]:
    return _emit("request_rollback", {"deployment_id": deployment_id, "reason": reason})


def draft_status_page(summary: str) -> dict[str, Any]:
    return _emit("draft_status_page", {"summary": summary, "published": False})


REGISTRY = {f.__name__: f for f in (create_ticket, link_to_incident, add_note, page_owner,
                                     request_rollback, draft_status_page)}
