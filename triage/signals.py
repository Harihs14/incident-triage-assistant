"""Deterministic signal extraction.

These checks do not depend on the model. They decide what the model is NOT
allowed to talk its way out of (security, data loss, outage), and they supply
hard facts (recent deploys, service health, open duplicates) as evidence.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any

from .context import OpsContext
from .models import Evidence
from .retrieval import tokenize

SECURITY_PATTERNS = [
    r"\b(another|other|wrong|different) (user|customer|tenant)'?s?\b",
    r"\bsomeone else'?s\b",
    r"\bleak(ed|ing)?\b", r"\bexpos(ed|ure)\b", r"\bunauthori[sz]ed\b",
    r"\bcredential", r"\bapi key\b", r"\bpassword", r"\bpii\b", r"\bphishing\b",
    r"\bbreach\b", r"\bprivilege", r"\badmin access\b", r"\bsecret(s)?\b.*\b(log|public|repo)",
]
DATA_LOSS_PATTERNS = [
    r"\bdata loss\b", r"\blost (data|records|orders|payments|writes)\b", r"\bmissing (records|orders|payments|data)\b",
    r"\bduplicate (charge|charges|payment|payments)\b", r"\bcharged twice\b", r"\bdouble[- ]charg",
    r"\bwrite(s)? fail", r"\breplication lag\b", r"\bcorrupt",
]
OUTAGE_PATTERNS = [r"\b(everything|whole site|entire (site|app)|all (users|customers|regions)) (is |are )?(down|failing)\b",
                   r"\bsite is down\b", r"\boutage\b", r"\b5\d\d(s)? everywhere\b"]
LOW_SEV_PATTERNS = [r"\btypo\b", r"\bcosmetic\b", r"\bmisaligned\b", r"\bdigest\b", r"\bmarketing email",
                    r"\bminor\b", r"\bdelayed (newsletter|digest|marketing)"]

CORE_SERVICES = {"auth", "payments", "api", "db", "edge", "search"}
REGRESSION_WINDOW = timedelta(hours=3)


def _any(patterns: list[str], text: str) -> list[str]:
    hits = []
    for p in patterns:
        m = re.search(p, text, flags=re.I)
        if m:
            hits.append(m.group(0))
    return hits


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def extract_signals(report_text: str, service: str | None, reported_at: str | None,
                    ctx: OpsContext) -> tuple[dict[str, Any], list[Evidence]]:
    text = report_text
    signals: dict[str, Any] = {}
    evidence: list[Evidence] = []

    signals["security_terms"] = _any(SECURITY_PATTERNS, text)
    signals["data_loss_terms"] = _any(DATA_LOSS_PATTERNS, text)
    signals["outage_terms"] = _any(OUTAGE_PATTERNS, text)
    signals["low_severity_terms"] = _any(LOW_SEV_PATTERNS, text)

    # Service health: how many core services are degraded right now?
    services = ctx.service_health["services"]
    degraded = sorted(s for s, h in services.items() if h["status"] != "healthy")
    core_degraded = [s for s in degraded if s in CORE_SERVICES]
    signals["degraded_services"] = degraded
    signals["widespread_outage"] = len(core_degraded) >= 3 or services.get("edge", {}).get("status") == "down"
    if degraded:
        evidence.append(Evidence(
            id="HEALTH", kind="service_health", title=f"Service health as of {ctx.service_health['as_of']}",
            snippet="; ".join(f"{s}: {services[s]['status']} (error rate {services[s]['error_rate']:.1%}, "
                              f"baseline {services[s]['baseline_error_rate']:.1%})" for s in degraded),
        ))

    # Recent deploy to the affected service => regression candidate.
    signals["recent_deploy"] = None
    rep_time = _parse(reported_at)
    if service and rep_time:
        for dep in ctx.deployments:
            dt = _parse(dep["deployed_at"])
            if dep["service"] == service and dt and timedelta(0) <= rep_time - dt <= REGRESSION_WINDOW:
                signals["recent_deploy"] = dep["id"]
                evidence.append(Evidence(
                    id=dep["id"], kind="deployment", title=f"{dep['service']} {dep['version']} deployed {dep['deployed_at']}",
                    snippet=dep["change"],
                ))
                break
    svc_health = services.get(service or "", None)
    signals["service_degraded"] = bool(svc_health and svc_health["status"] != "healthy")

    # Duplicate: open incident on the same service with strong token overlap.
    signals["duplicate_of"] = None
    words = set(tokenize(text))
    for inc in ctx.prior_incidents:
        if inc["status"] != "open":
            continue
        inc_words = set(tokenize(inc["title"] + " " + inc["summary"]))
        overlap = len(words & inc_words) / max(1, len(words))
        same_service = (service == inc["service"]) or (inc["service"] in words)
        if same_service and overlap >= 0.35:
            signals["duplicate_of"] = inc["id"]
            break

    # Missing information that an on-call human would need.
    missing = []
    if not service:
        missing.append("affected service is not stated")
    if not reported_at:
        missing.append("time the problem started is not stated")
    if len(tokenize(text)) < 6:
        missing.append("symptom description is too short to act on (no error, scope or user impact)")
    if not re.search(r"\d+\s?%|\b\d+ (users|customers|requests|orders|tickets)\b|\b(all|some|many|one|single|every|few)\b", text, re.I):
        missing.append("scope / number of affected users is unknown")
    signals["missing_information"] = missing

    # Always surface the policy runbook for high-risk signals, even if wording differs.
    pinned = []
    if signals["security_terms"]:
        pinned.append("RB-SEC-01")
    if signals["widespread_outage"] or signals["outage_terms"]:
        pinned.append("RB-OUT-01")
    for rb in ctx.runbooks:
        if rb["id"] in pinned:
            evidence.append(Evidence(id=rb["id"], kind="runbook", title=rb["title"], snippet=rb["text"], score=1.0))
    return signals, evidence
