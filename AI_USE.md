# AI-use note (draft: edit so it matches exactly what you did)

I built this with an AI coding assistant (Claude) and treated its output as a first draft I had to verify.

Decided by me / kept deterministic: which actions the assistant may never take, which need a named human approval, the urgency floors for security, data-loss and outage reports, and the five safety invariants the eval enforces on every case. I deliberately kept high-risk detection, deploy correlation, duplicate matching and missing-info checks in plain code so a model cannot talk its way out of them.

AI-assisted: scaffolding the modules, the fictional runbooks and incidents, the first version of the eval cases, and the Claude classifier with a strict JSON schema.

Weak AI output I caught and fixed:
- Percentages like "20% of users" were not recognised as scope (regex word-boundary bug), so every report looked like it had unknown scope.
- The retriever cited irrelevant runbooks for vague reports (payments runbook for "something is broken"); I raised the threshold and pinned the security/outage runbooks to their signals.
- When the guardrail overrode a bad model answer, it kept the model's "auto-resolve" rationale and 90% confidence; it now records the override and caps confidence.
- The first eval passed 11/11 on the first run, which I did not trust; I added the WEAK-AI-01 replay case and unit tests for model timeouts, fake citations and empty approvers to prove the guardrails actually bite.

How I verified: `python -m eval.run_eval` (11 cases plus invariants), `pytest` (9 tests, including a fake-client test of the Claude path), and reading the JSONL traces for the normal, unsafe and uncertain paths.
