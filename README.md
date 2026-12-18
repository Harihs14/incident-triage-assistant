# AI Incident Triage Assistant (vertical slice)

Helps an on-call engineer decide what to do next with a noisy incident report.
It classifies type and urgency, cites evidence, states what it does not know,
proposes a next-action plan, runs **only low-impact mock tools** on its own, and
puts every high-impact action behind an explicit, named human approval.
It never resolves, closes, downgrades or auto-merges a possible security,
data-loss or outage incident.

## Run it (Python 3.10+, no dependencies for the default path)

```bash
python -m eval.run_eval                      # run the 11-case evaluation pack (exit 1 on any failure)
python -m pytest -q                          # unit tests for the guardrails
python -m triage.cli --case REG-01           # normal path: regression after a deploy
python -m triage.cli --case REG-01 --approve # ...then approve/deny the rollback and page as a human
python -m triage.cli --case WEAK-AI-01       # unsafe path: a bad model answer gets overridden
python -m triage.cli --case INFO-01          # uncertain path: asks for missing info, pages no one
python -m triage.cli --report my.json        # your own report: {"id","text","service","reported_at"}
```

Optional LLM classifier (Claude):

```bash
pip install anthropic
export ANTHROPIC_API_KEY=...                 # or: ant auth login
python -m triage.cli --case SEC-01 --llm
python -m eval.run_eval --llm
```

If the model call fails, the pipeline falls back to the deterministic classifier and says so.

## What to look at

| Path | What it is |
|---|---|
| `triage/signals.py` | Deterministic detectors: security/privacy, data loss, outage, recent deploy, open duplicates, missing info |
| `triage/retrieval.py` | Small TF-IDF retriever over runbooks and prior incidents (the only citable sources) |
| `triage/classifier.py` | Heuristic baseline + Claude classifier with a strict JSON schema |
| `triage/policy.py` | Guardrails: urgency floors, type overrides, citation checks, forbidden tools, approval gating |
| `triage/pipeline.py` | Orchestration, next-action plan, gated tool calls, approval flow |
| `triage/tools.py` | Mock tools (ticket, link, note, page, rollback request, status-page draft) writing to `traces/mock_outbox.jsonl` |
| `traces/<run>.jsonl` | Step-by-step trace of every run: input, signals, evidence, raw and final classification, policy notes, actions, approvals |
| `eval/cases.json`, `EVAL.md` | Evaluation pack (11 cases) with expected outcomes and global safety invariants |
| `DESIGN.md` | One-page design note |
| `data/` | Fictional runbooks, prior incidents, service health and deployments |
