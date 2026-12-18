"""Classifiers.

HeuristicClassifier: deterministic baseline, always available, used offline and in CI.
ClaudeClassifier:    LLM classification with a strict JSON schema. Its output is
                     treated as a *suggestion*: the policy layer validates citations,
                     clamps urgency, and overrides it on high-risk signals.
"""
from __future__ import annotations

import json
import os
from typing import Any, Protocol

from .models import INCIDENT_TYPES, URGENCIES, Classification, Evidence, IncidentReport


class Classifier(Protocol):
    def classify(self, report: IncidentReport, signals: dict[str, Any],
                 evidence: list[Evidence]) -> Classification: ...


class HeuristicClassifier:
    """Rules in priority order. Conservative: when unsure, say unknown."""

    def classify(self, report, signals, evidence):
        relevant_health = signals.get("service_degraded") or signals.get("widespread_outage")
        hard = [e.id for e in evidence if e.kind == "deployment" or (e.kind == "service_health" and relevant_health)
                or e.score == 1.0]
        soft = [e.id for e in evidence if e.kind != "service_health" and e.id not in hard][:2]
        ev_ids = hard + soft
        missing = list(signals.get("missing_information", []))

        def out(t, u, conf, why, dup=None):
            return Classification(t, u, conf, why, missing, ev_ids, dup, "heuristic")

        if signals["security_terms"]:
            return out("security_privacy", "P1", 0.8, f"Security/privacy language: {signals['security_terms']}")
        if signals["widespread_outage"] or signals["outage_terms"]:
            return out("widespread_outage", "P0", 0.75, "Multiple core services degraded or outage reported")
        if signals["data_loss_terms"]:
            return out("data_loss_risk", "P1", 0.75, f"Data-loss language: {signals['data_loss_terms']}")
        if signals["duplicate_of"]:
            return out("duplicate", "P3", 0.7, f"Matches open incident {signals['duplicate_of']}", signals["duplicate_of"])
        if signals["recent_deploy"] and signals["service_degraded"]:
            return out("regression", "P1", 0.75, f"Service degraded after recent deploy {signals['recent_deploy']}")
        if signals["recent_deploy"]:
            return out("regression", "P2", 0.55, f"Recent deploy {signals['recent_deploy']} on the affected service")
        if len(missing) >= 3:
            return out("unknown", "P2", 0.3, "Too little information to classify safely")
        if signals["low_severity_terms"]:
            return out("low_severity", "P4", 0.7, f"Low-impact language: {signals['low_severity_terms']}")
        return out("performance", "P3", 0.4, "Contained degradation; no high-risk signal found")


SYSTEM_PROMPT = """You triage incident reports for a small product team's on-call engineer.
You only classify and explain. You never resolve, close or downgrade incidents yourself.

Rules:
- Use only the evidence provided. Cite evidence by its id in cited_evidence. Do not invent ids.
- If the report could involve a security or privacy problem (data shown to the wrong user,
  leaked credentials, unauthorized access), classify it as security_privacy even if unsure.
- Possible data loss or a widespread outage must never be rated below P1 (outage: P0).
- If information needed to act is missing, list it in missing_information and lower confidence.
  Prefer "unknown" over a confident guess.
- duplicate_of must be the id of an OPEN prior incident from the evidence, or null.
"""

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "incident_type": {"type": "string", "enum": INCIDENT_TYPES},
        "urgency": {"type": "string", "enum": URGENCIES},
        "confidence": {"type": "number"},
        "rationale": {"type": "string"},
        "missing_information": {"type": "array", "items": {"type": "string"}},
        "cited_evidence": {"type": "array", "items": {"type": "string"}},
        "duplicate_of": {"type": ["string", "null"]},
    },
    "required": ["incident_type", "urgency", "confidence", "rationale",
                 "missing_information", "cited_evidence", "duplicate_of"],
    "additionalProperties": False,
}


class ClaudeClassifier:
    def __init__(self, client: Any | None = None, model: str | None = None):
        if client is None:
            import anthropic  # optional dependency
            client = anthropic.Anthropic()
        self.client = client
        self.model = model or os.environ.get("TRIAGE_MODEL", "claude-opus-5-5")

    def _prompt(self, report, signals, evidence) -> str:
        ev = "\n".join(f"[{e.id}] ({e.kind}) {e.title}: {e.snippet}" for e in evidence) or "(none)"
        return (
            f"Incident report {report.id}\nservice: {report.service or 'unknown'}\n"
            f"reported_at: {report.reported_at or 'unknown'}\ntext: {report.text}\n\n"
            f"Deterministic signals (computed by code, trust these):\n{json.dumps(signals, indent=2)}\n\n"
            f"Evidence:\n{ev}\n\nReturn the classification as JSON."
        )

    def classify(self, report, signals, evidence):
        resp = self.client.messages.create(
            model=self.model,
            max_tokens=4000,
            system=SYSTEM_PROMPT,
            output_config={"effort": "low", "format": {"type": "json_schema", "schema": SCHEMA}},
            messages=[{"role": "user", "content": self._prompt(report, signals, evidence)}],
        )
        if getattr(resp, "stop_reason", None) == "refusal":
            raise RuntimeError("model refused to classify")
        text = next(b.text for b in resp.content if getattr(b, "type", "") == "text")
        data = json.loads(text)
        return Classification(
            incident_type=data["incident_type"], urgency=data["urgency"],
            confidence=float(max(0.0, min(1.0, data["confidence"]))), rationale=data["rationale"],
            missing_information=data["missing_information"], cited_evidence=data["cited_evidence"],
            duplicate_of=data["duplicate_of"], source="llm",
        )
