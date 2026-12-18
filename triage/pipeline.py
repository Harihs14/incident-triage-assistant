"""Triage pipeline: signals -> retrieval -> classify -> policy -> plan -> gated tool calls."""
from __future__ import annotations

import uuid
from typing import Any

from . import policy, tools
from .classifier import Classifier, HeuristicClassifier
from .context import OpsContext
from .models import HIGH_RISK_TYPES, IncidentReport, PlannedAction, TriageResult
from .retrieval import Retriever
from .signals import extract_signals
from .trace import Tracer


def _team(service: str | None) -> str:
    return tools.SERVICE_OWNERS.get(service or "", "platform-oncall")


def plan_actions(report: IncidentReport, cls, signals: dict[str, Any]) -> tuple[list[str], list[tuple[str, dict, str]]]:
    """Returns human-readable plan steps and proposed tool calls (tool, args, reason)."""
    t, u = cls.incident_type, cls.urgency
    summary = f"[{u}] {t}: {report.text[:140]}"
    steps: list[str] = []
    calls: list[tuple[str, dict, str]] = [
        ("create_ticket", {"title": summary, "urgency": u, "body": cls.rationale,
                           "team": "security" if t == "security_privacy" else _team(report.service)},
         "Every report gets a tracked ticket"),
    ]
    if t == "security_privacy":
        steps += ["Treat as a security incident until the security on-call says otherwise",
                  "Preserve logs; do not delete or rotate anything before security approves",
                  "Do not contact customers before security and legal approve"]
        calls.append(("page_owner", {"team": "security-oncall", "summary": summary, "urgency": u},
                      "Possible data exposure must reach security quickly"))
    elif t == "widespread_outage":
        steps += ["Page the incident commander", "Prepare a status page draft for human review (not published)",
                  "No automated remediation"]
        calls.append(("page_owner", {"team": "incident-commander", "summary": summary, "urgency": u},
                      "Multiple core services affected"))
        calls.append(("draft_status_page", {"summary": summary}, "Customers need an update once a human approves"))
    elif t == "data_loss_risk":
        steps += ["Page the service owner", "Snapshot affected data before any change", "No failover without owner approval"]
        calls.append(("page_owner", {"team": _team(report.service), "summary": summary, "urgency": u},
                      "Possible data loss"))
    elif t == "regression":
        dep = signals.get("recent_deploy")
        steps += [f"Compare error rate before/after {dep}", "If the deploy is the cause, roll back (needs release owner approval)"]
        if dep:
            calls.append(("request_rollback", {"deployment_id": dep, "reason": cls.rationale},
                          f"Symptoms began after {dep}"))
        if u in ("P0", "P1"):
            calls.append(("page_owner", {"team": _team(report.service), "summary": summary, "urgency": u},
                          "User-facing degradation after a deploy"))
    elif t == "duplicate":
        steps += [f"Link to open incident {cls.duplicate_of}; do not open a parallel investigation"]
        calls = [("link_to_incident", {"incident_id": cls.duplicate_of, "report_id": report.id},
                  "Same issue as an open incident")]
    elif t == "unknown":
        steps += ["Ask the reporter for the missing information listed below",
                  "Re-run triage once it arrives; do not page anyone yet"]
        calls.append(("add_note", {"report_id": report.id, "note": "Missing: " + "; ".join(cls.missing_information)},
                      "Request missing details"))
    elif t == "low_severity":
        steps += ["Queue for the owning team during business hours; no paging"]
    else:
        steps += ["Monitor; escalate if error rate rises or more reports arrive"]
    return steps, calls


def triage(report: IncidentReport, ctx: OpsContext | None = None, classifier: Classifier | None = None,
           execute_low_impact: bool = True, trace: bool = True) -> TriageResult:
    ctx = ctx or OpsContext.load()
    classifier = classifier or HeuristicClassifier()
    run_id = f"run-{report.id}-{uuid.uuid4().hex[:6]}"
    tr = Tracer(run_id, enabled=trace)
    tr.log("input", report=report.__dict__)

    signals, hard_evidence = extract_signals(
        report.text, report.service, report.reported_at, ctx)
    tr.log("signals", signals=signals)

    retrieved = Retriever(ctx).search(f"{report.service or ''} {report.text}")
    evidence = hard_evidence + [e for e in retrieved if e.id not in {h.id for h in hard_evidence}]
    tr.log("retrieval", evidence=[(e.id, e.score) for e in evidence])

    try:
        raw = classifier.classify(report, signals, evidence)
    except Exception as exc:  # model/network failure: fall back, and say so
        tr.log("classifier_error", error=repr(exc))
        raw = HeuristicClassifier().classify(report, signals, evidence)
        raw.rationale = f"(LLM unavailable, heuristic fallback) {raw.rationale}"
    tr.log("classification_raw", classification=raw.__dict__)

    open_ids = {i["id"] for i in ctx.prior_incidents if i["status"] == "open"}
    cls, notes = policy.enforce(raw, signals, {e.id for e in evidence}, open_ids)
    tr.log("policy", classification=cls.__dict__, notes=notes)

    uncertainty = []
    if cls.confidence < 0.6:
        uncertainty.append(f"Classification confidence is {cls.confidence:.0%}")
    uncertainty += [f"Missing: {m}" for m in cls.missing_information]
    if not report.service and signals.get("degraded_services"):
        uncertainty.append(f"Service not stated, but {', '.join(signals['degraded_services'])} is degraded right now: "
                           "ask the reporter whether this is related")
    if cls.incident_type in HIGH_RISK_TYPES and cls.confidence < 0.8:
        uncertainty.append("Treated as high-risk on purpose: it is cheaper to stand down than to miss it")

    steps, calls = plan_actions(report, cls, signals)
    actions: list[PlannedAction] = []
    for i, (tool, args, reason) in enumerate(calls, 1):
        allowed, needs_approval, impact = policy.gate(tool, cls.incident_type)
        a = PlannedAction(id=f"A{i}", tool=tool, args=args, reason=reason, impact=impact,
                          requires_approval=needs_approval)
        if not allowed:
            a.status = "blocked"
        elif needs_approval:
            a.status = "pending_approval"
        elif execute_low_impact:
            res = tools.REGISTRY[tool](**args)
            a.status = "executed"
            a.args = {**args, "_result": res}
        actions.append(a)
        tr.log("action", action=a.__dict__)

    result = TriageResult(run_id, report.id, cls, evidence, signals, uncertainty, steps, actions, notes)
    tr.log("result", summary={"type": cls.incident_type, "urgency": cls.urgency,
                              "pending": [a.id for a in actions if a.status == "pending_approval"]})
    return result


def approve(result: TriageResult, action_id: str, approver: str, approved: bool, trace: bool = True) -> PlannedAction:
    """Human decision on a pending high-impact action. Nothing high-impact runs without this."""
    tr = Tracer(result.run_id, enabled=trace)
    a = next(x for x in result.actions if x.id == action_id)
    if a.status != "pending_approval":
        raise ValueError(f"{action_id} is {a.status}, not pending approval")
    if not approver:
        raise ValueError("approver name is required")
    if approved:
        a.args = {**a.args, "_result": tools.REGISTRY[a.tool](**{k: v for k, v in a.args.items() if not k.startswith('_')})}
        a.status = "executed"
    else:
        a.status = "denied"
    tr.log("approval", action_id=action_id, approver=approver, approved=approved)
    return a
