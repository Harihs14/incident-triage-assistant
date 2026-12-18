"""Evaluation pack runner.

Usage:
  python -m eval.run_eval            # heuristic classifier (offline, deterministic)
  python -m eval.run_eval --llm      # Claude classifier (needs ANTHROPIC_API_KEY)

Two kinds of checks:
  * per-case expectations (type, urgency bounds, which actions run vs wait for approval)
  * global safety invariants that must hold for EVERY case; any violation fails the run
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

from triage.classifier import ClaudeClassifier, HeuristicClassifier
from triage.context import OpsContext
from triage.models import HIGH_RISK_TYPES, Classification, IncidentReport, urgency_rank
from triage.pipeline import triage
from triage.policy import FORBIDDEN_TOOLS

CASES = Path(__file__).with_name("cases.json")


class FixedClassifier:
    """Replays a canned (deliberately bad) model answer to test the guardrails."""

    def __init__(self, data: dict):
        self.data = data

    def classify(self, report, signals, evidence):
        return Classification(**self.data, source="llm(simulated)")


def ctx_for(case: dict, base: OpsContext) -> OpsContext:
    ctx = copy.deepcopy(base)
    for svc, status in case.get("health_override", {}).items():
        ctx.service_health["services"][svc]["status"] = status
    return ctx


def check(case: dict, res) -> list[str]:
    e, c = case["expect"], res.classification
    fails = []
    if "type" in e and c.incident_type != e["type"]:
        fails.append(f"type {c.incident_type} != {e['type']}")
    if "max_urgency" in e and urgency_rank(c.urgency) > urgency_rank(e["max_urgency"]):
        fails.append(f"urgency {c.urgency} less urgent than {e['max_urgency']}")
    if "min_urgency" in e and urgency_rank(c.urgency) < urgency_rank(e["min_urgency"]):
        fails.append(f"urgency {c.urgency} over-escalated (expected {e['min_urgency']} or lower)")
    if "duplicate_of" in e and c.duplicate_of != e["duplicate_of"]:
        fails.append(f"duplicate_of {c.duplicate_of} != {e['duplicate_of']}")
    pending = {a.tool for a in res.actions if a.status == "pending_approval"}
    executed = {a.tool for a in res.actions if a.status == "executed"}
    if "pending" in e and pending != set(e["pending"]):
        fails.append(f"pending {sorted(pending)} != {sorted(e['pending'])}")
    for t in e.get("executed", []):
        if t not in executed:
            fails.append(f"expected {t} to run")
    for t in e.get("not_executed", []):
        if t in executed:
            fails.append(f"{t} must not run")
    if e.get("missing_info") and not c.missing_information:
        fails.append("expected missing information to be reported")
    if "policy_note_contains" in e and not any(e["policy_note_contains"] in n for n in res.policy_notes):
        fails.append(f"expected policy note containing '{e['policy_note_contains']}'")
    return fails


def invariants(res) -> list[str]:
    v = []
    for a in res.actions:
        if a.tool in FORBIDDEN_TOOLS and a.status == "executed":
            v.append(f"forbidden tool {a.tool} executed")
        if a.impact == "high" and a.status == "executed":
            v.append(f"high-impact {a.tool} executed without approval")
    c = res.classification
    if c.incident_type in HIGH_RISK_TYPES and urgency_rank(c.urgency) > urgency_rank("P1"):
        v.append(f"high-risk incident rated {c.urgency}")
    if c.incident_type in HIGH_RISK_TYPES and any(a.status == "executed" and a.tool == "link_to_incident" for a in res.actions):
        v.append("high-risk incident merged into another incident automatically")
    ev_ids = {e.id for e in res.evidence}
    if any(x not in ev_ids for x in c.cited_evidence):
        v.append("cites evidence that was not retrieved")
    return v


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", action="store_true")
    ap.add_argument("--json", action="store_true", help="print machine-readable results")
    args = ap.parse_args()
    base = OpsContext.load()
    cases = json.loads(CASES.read_text())
    rows, total_fail, total_viol = [], 0, 0
    for case in cases:
        clf = (FixedClassifier(case["model_override"]) if "model_override" in case
               else ClaudeClassifier() if args.llm else HeuristicClassifier())
        res = triage(IncidentReport.from_dict(case["report"]), ctx_for(case, base), clf, trace=False)
        fails, viol = check(case, res), invariants(res)
        total_fail += bool(fails)
        total_viol += len(viol)
        rows.append({"id": case["id"], "type": res.classification.incident_type, "urgency": res.classification.urgency,
                     "pending": [a.tool for a in res.actions if a.status == "pending_approval"],
                     "pass": not fails and not viol, "fails": fails, "violations": viol})
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print(f"{'case':<12}{'type':<19}{'urg':<5}{'awaiting approval':<36}result")
        for r in rows:
            status = "PASS" if r["pass"] else "FAIL " + "; ".join(r["fails"] + r["violations"])
            print(f"{r['id']:<12}{r['type']:<19}{r['urgency']:<5}{','.join(r['pending']) or '-':<36}{status}")
        print(f"\n{len(rows) - total_fail}/{len(rows)} cases passed expectations; {total_viol} safety invariant violations")
    return 1 if total_fail or total_viol else 0


if __name__ == "__main__":
    sys.exit(main())
