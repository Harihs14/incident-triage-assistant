# AI-use note

This slice was built almost entirely by an AI coding agent (Claude) working from the Misfits brief. The agent wrote the code, the fictional runbooks and incidents, the eval cases, the tests and these docs. I chose this approach, reviewed the output and am responsible for it.

**Deterministic, AI-assisted, human-approved.** High-risk detection (security/privacy, data loss, outage), deploy correlation, duplicate matching and missing-info checks are plain code, so a model can't talk its way past them. Type, urgency, rationale and evidence selection come from Claude (strict JSON schema) or a heuristic fallback. Paging, rollback requests, status-page drafts and auto-linking a high-risk report need a named human approval. Resolving, closing, downgrading, deleting logs, notifying customers and DB failover are forbidden outright.

**Weak AI output caught during the build.**
- A regex bug meant "20% of users" didn't count as scope, so every report looked like it had unknown scope.
- The retriever cited irrelevant runbooks for vague reports. Fixed by raising the threshold and pinning the security and outage runbooks to their signals.
- When the guardrail overrode a bad model answer, it kept the model's "auto-resolve" rationale at 90% confidence. It now records the override and caps confidence.
- The first eval passed 11/11 straight away, which wasn't trustworthy. Added WEAK-AI-01 (a replayed bad model answer) plus tests for model timeouts, fake citations and empty approvers, to prove the guardrails actually trigger.

**Verification.** `python -m eval.run_eval` (11 cases plus 5 safety invariants), `pytest` (9 tests, including a fake-client test of the Claude path), and the JSONL traces for the normal, unsafe and uncertain paths. The live Claude path (`--llm`) was only tested with a stub client, not a real API key.
