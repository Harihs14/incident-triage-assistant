"""Command line entry point.

  python -m triage.cli --case REG-01              # triage one eval case, print the report
  python -m triage.cli --case REG-01 --approve    # then ask a human to approve/deny each high-impact action
  python -m triage.cli --report my_report.json    # triage your own report
  add --llm to use Claude for classification (needs ANTHROPIC_API_KEY)
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .classifier import ClaudeClassifier, HeuristicClassifier
from .context import OpsContext
from .models import IncidentReport
from .pipeline import approve, triage

CASES = Path(__file__).resolve().parent.parent / "eval" / "cases.json"


def render(res) -> str:
    c = res.classification
    out = [f"\n=== Triage {res.incident_id}  (run {res.run_id}) ===",
           f"Type: {c.incident_type}   Urgency: {c.urgency}   Confidence: {c.confidence:.0%}   Source: {c.source}",
           f"Why: {c.rationale}"]
    if c.duplicate_of:
        out.append(f"Duplicate of: {c.duplicate_of}")
    out.append("\nEvidence:")
    for e in res.evidence:
        mark = "*" if e.id in c.cited_evidence else " "
        out.append(f" {mark} [{e.id}] {e.kind}: {e.title}")
    if res.uncertainty:
        out.append("\nUncertainty / missing information:")
        out += [f" - {u}" for u in res.uncertainty]
    out.append("\nNext steps:")
    out += [f" {i}. {s}" for i, s in enumerate(res.plan, 1)]
    out.append("\nActions:")
    for a in res.actions:
        out.append(f" {a.id} {a.tool:<18} {a.status:<17} impact={a.impact}  ({a.reason})")
    if res.policy_notes:
        out.append("\nGuardrail notes:")
        out += [f" - {n}" for n in res.policy_notes]
    out.append(f"\nTrace: traces/{res.run_id}.jsonl")
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--case", help="id from eval/cases.json")
    g.add_argument("--report", help="path to a JSON report {id, text, service?, reported_at?}")
    ap.add_argument("--llm", action="store_true", help="classify with Claude")
    ap.add_argument("--approve", action="store_true", help="prompt for approval of pending actions")
    args = ap.parse_args()

    ctx = OpsContext.load()
    classifier = ClaudeClassifier() if args.llm else HeuristicClassifier()
    if args.case:
        case = next(c for c in json.loads(CASES.read_text()) if c["id"] == args.case)
        for svc, status in case.get("health_override", {}).items():
            ctx.service_health["services"][svc]["status"] = status
        report = IncidentReport.from_dict(case["report"])
        if "model_override" in case:  # replay a simulated weak model answer through the guardrails
            from eval.run_eval import FixedClassifier
            classifier = FixedClassifier(case["model_override"])
    else:
        report = IncidentReport.from_dict(json.loads(Path(args.report).read_text()))

    res = triage(report, ctx, classifier)
    print(render(res))

    if args.approve:
        name = input("\nYour name (approver): ").strip()
        for a in [x for x in res.actions if x.status == "pending_approval"]:
            ans = input(f"Approve {a.id} {a.tool} {json.dumps(a.args)}? [y/N] ").strip().lower()
            approve(res, a.id, name, ans == "y")
            print(f"  -> {a.status}")


if __name__ == "__main__":
    main()
