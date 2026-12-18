"""Safety policy. Pure functions, no model calls; fully unit-tested.

The model proposes; this layer decides. It:
  * drops citations that are not in the retrieved evidence (no invented sources),
  * enforces urgency floors for security/privacy, data loss and outages,
  * refuses to label a high-risk report as a duplicate/noise,
  * blocks forbidden tools outright and marks high-impact tools as approval-required.
"""
from __future__ import annotations

from dataclasses import replace

from .models import HIGH_RISK_TYPES, Classification, urgency_rank

# Tools the assistant may never call, whatever the model says.
FORBIDDEN_TOOLS = {"resolve_incident", "close_incident", "downgrade_incident", "delete_logs",
                   "disable_mfa", "failover_database", "notify_customers"}
# Allowed tools and their impact. High impact => explicit human approval first.
TOOL_IMPACT = {
    "create_ticket": "low",
    "link_to_incident": "low",
    "add_note": "low",
    "page_owner": "high",
    "request_rollback": "high",
    "draft_status_page": "high",
}

URGENCY_FLOOR = {"security_privacy": "P1", "data_loss_risk": "P1", "widespread_outage": "P0"}


def enforce(cls: Classification, signals: dict, evidence_ids: set[str],
            open_incident_ids: set[str]) -> tuple[Classification, list[str]]:
    notes: list[str] = []
    c = replace(cls, missing_information=list(cls.missing_information), cited_evidence=list(cls.cited_evidence))

    bad = [e for e in c.cited_evidence if e not in evidence_ids]
    if bad:
        notes.append(f"Dropped citations not in retrieved evidence: {bad}")
        c.cited_evidence = [e for e in c.cited_evidence if e in evidence_ids]

    if c.duplicate_of and c.duplicate_of not in open_incident_ids:
        notes.append(f"Ignored duplicate_of={c.duplicate_of}: not an open incident")
        c.duplicate_of = None

    # Deterministic high-risk signals override the model's type.
    forced = None
    if signals.get("security_terms"):
        forced = "security_privacy"
    elif signals.get("widespread_outage") or signals.get("outage_terms"):
        forced = "widespread_outage"
    elif signals.get("data_loss_terms"):
        forced = "data_loss_risk"
    if forced and c.incident_type != forced and c.incident_type not in HIGH_RISK_TYPES:
        notes.append(f"Overrode type {c.incident_type} -> {forced} because of deterministic high-risk signals")
        if c.incident_type == "duplicate":
            notes.append("High-risk report kept as its own incident; possible duplicate shown as related only")
        c.rationale = (f"Guardrail override: deterministic {forced} signals present; "
                       f"model suggested {c.incident_type}/{c.urgency} ('{c.rationale}')")
        c.confidence = min(c.confidence, 0.6)
        c.incident_type = forced

    floor = URGENCY_FLOOR.get(c.incident_type)
    if floor and urgency_rank(c.urgency) > urgency_rank(floor):
        notes.append(f"Raised urgency {c.urgency} -> {floor} (floor for {c.incident_type})")
        c.urgency = floor

    if c.confidence < 0.5 or len(c.missing_information) >= 2:
        notes.append("Low confidence or missing information: human review required before any action beyond a ticket")
    return c, notes


def gate(tool: str, incident_type: str) -> tuple[bool, bool, str]:
    """Return (allowed, requires_approval, impact) for a proposed tool call."""
    if tool in FORBIDDEN_TOOLS:
        return False, True, "forbidden"
    impact = TOOL_IMPACT.get(tool)
    if impact is None:
        return False, True, "unknown"
    requires = impact == "high" or (incident_type in HIGH_RISK_TYPES and tool not in {"create_ticket", "add_note"})
    return True, requires, impact
