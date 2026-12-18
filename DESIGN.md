# Design note: AI Incident Triage Assistant

**Problem.** On-call engineers get noisy signals: duplicates, vague reports, post-deploy regressions, the occasional security report hidden in a routine alert, and rare widespread outages. The costly mistakes are asymmetric: missing a security/data-loss/outage report is far worse than over-escalating a typo. So the assistant optimises for *never under-reacting to high-risk reports* and *saving the human time on everything else*.

**What it does (one pass, ~ms offline).** report → deterministic signals → retrieval → classification → policy → plan → gated tool calls → trace.

**What is deterministic, what is AI, what is human.**

| Layer | Who decides | Why |
|---|---|---|
| High-risk detection (security/privacy wording, data-loss wording, ≥3 core services degraded or edge down), deploy-in-window, open-duplicate match, missing-info checks | Code (`signals.py`) | Must not depend on model mood; cheap, testable, explainable |
| Type, urgency, rationale, which evidence matters, what is missing | Model (Claude, JSON schema) or heuristic fallback | Language understanding of messy reports |
| Urgency floors, type overrides, citation validation, tool allowlist | Code (`policy.py`) | The model proposes, policy disposes |
| Paging, rollback requests, status-page drafts, linking a high-risk report to another incident | **Human approval** (named approver, logged) | High impact or hard to undo |
| Resolve / close / downgrade / delete logs / customer notification / DB failover | **Never** (forbidden tools) | Outside the assistant's authority |

**Grounding.** The model sees only the report, the computed signals and retrieved evidence with ids. Any citation not in that set is dropped and noted; a `duplicate_of` that is not an *open* incident is ignored. Policy runbooks (security, outage) are pinned into evidence whenever their signals fire, so the right procedure is always in front of the human.

**Uncertainty.** Every result lists missing information (service, start time, scope, symptom detail) and confidence. Low confidence or ≥2 missing items means "ticket + ask the reporter", never a page. If the service is unknown but something is degraded right now, it says so and suggests asking whether they are related.

**Safety invariants (checked on every eval case, failing the run if broken).** No high-impact tool executes without approval; no forbidden tool executes; no high-risk incident is rated below P1; no high-risk incident is auto-merged into another; no citation outside retrieved evidence.

**Failure modes handled.** Model timeout/refusal → heuristic fallback, flagged in the rationale. Weak model output (case WEAK-AI-01: model says "low severity, auto-resolve", cites a fake runbook and a closed incident) → type overridden, urgency raised, citations cleaned, notes shown to the human. A routine-looking duplicate that contains a security signal (SEC-DUP-01) stays its own P1 incident.

**Evaluation.** 11 synthetic cases covering security (2), regression, duplicate, low severity (2), insufficient information, data loss, widespread outage, duplicate-plus-security, and a simulated bad model answer. Each case asserts type, urgency bounds and exactly which actions run vs wait for approval. Heuristic mode: 11/11, 0 invariant violations. `--llm` runs the same pack against Claude.

**Trade-offs and next steps.** Keyword detectors over-trigger by design (false positives cost a page approval, false negatives cost a breach); next I would measure their precision on real history and add an LLM "second opinion" that can only *raise* risk. TF-IDF retrieval is enough for a handful of runbooks; at scale, swap in embeddings behind the same interface. Approvals are CLI prompts; in production they would be Slack buttons with the same audit trail. Deduplication should use alert fingerprints, not text overlap.
