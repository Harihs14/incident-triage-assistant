from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

INCIDENT_TYPES = [
    "security_privacy",   # data exposure, credential leak, unauthorized access
    "data_loss_risk",     # lost/duplicated writes, replication failure
    "widespread_outage",  # many core services or edge down
    "regression",         # started right after a deploy to the affected service
    "duplicate",          # same issue as an open incident
    "performance",        # latency / degraded but contained
    "low_severity",       # cosmetic or delayed non-critical work
    "unknown",            # not enough information to say
]

# P0 is the most urgent. Lower number = more urgent.
URGENCIES = ["P0", "P1", "P2", "P3", "P4"]

HIGH_RISK_TYPES = {"security_privacy", "data_loss_risk", "widespread_outage"}


def urgency_rank(u: str) -> int:
    return URGENCIES.index(u)


@dataclass
class IncidentReport:
    id: str
    text: str
    service: str | None = None
    reported_at: str | None = None
    reporter: str | None = None

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "IncidentReport":
        return cls(
            id=d["id"],
            text=d["text"],
            service=d.get("service"),
            reported_at=d.get("reported_at"),
            reporter=d.get("reporter"),
        )


@dataclass
class Evidence:
    id: str
    kind: str          # runbook | prior_incident | deployment | service_health
    title: str
    snippet: str
    score: float = 0.0


@dataclass
class Classification:
    incident_type: str
    urgency: str
    confidence: float
    rationale: str
    missing_information: list[str] = field(default_factory=list)
    cited_evidence: list[str] = field(default_factory=list)
    duplicate_of: str | None = None
    source: str = "heuristic"   # heuristic | llm


@dataclass
class PlannedAction:
    id: str
    tool: str
    args: dict[str, Any]
    reason: str
    impact: str                # low | high
    requires_approval: bool
    status: str = "planned"    # planned | executed | pending_approval | blocked | denied


@dataclass
class TriageResult:
    run_id: str
    incident_id: str
    classification: Classification
    evidence: list[Evidence]
    signals: dict[str, Any]
    uncertainty: list[str]
    plan: list[str]
    actions: list[PlannedAction]
    policy_notes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
