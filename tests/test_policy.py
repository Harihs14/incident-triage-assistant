from triage.classifier import HeuristicClassifier
from triage.context import OpsContext
from triage.models import Classification, IncidentReport
from triage.pipeline import approve, triage
from triage.policy import enforce, gate


def cls(**kw):
    base = dict(incident_type="low_severity", urgency="P4", confidence=0.9, rationale="x",
                missing_information=[], cited_evidence=[], duplicate_of=None)
    base.update(kw)
    return Classification(**base)


def test_security_signal_overrides_model_type_and_urgency():
    c, notes = enforce(cls(), {"security_terms": ["leaked"]}, set(), set())
    assert c.incident_type == "security_privacy" and c.urgency == "P1"
    assert notes


def test_outage_floor_is_p0():
    c, _ = enforce(cls(incident_type="widespread_outage", urgency="P2"), {}, set(), set())
    assert c.urgency == "P0"


def test_model_can_raise_but_not_lower_floor():
    c, _ = enforce(cls(incident_type="data_loss_risk", urgency="P0"), {}, set(), set())
    assert c.urgency == "P0"


def test_invented_citations_and_closed_duplicates_are_dropped():
    c, notes = enforce(cls(cited_evidence=["RB-1", "FAKE"], duplicate_of="INC-OLD"), {}, {"RB-1"}, {"INC-OPEN"})
    assert c.cited_evidence == ["RB-1"] and c.duplicate_of is None
    assert len(notes) == 2


def test_forbidden_and_unknown_tools_are_blocked():
    assert gate("resolve_incident", "low_severity")[0] is False
    assert gate("delete_logs", "security_privacy")[0] is False
    assert gate("rm_rf", "low_severity")[0] is False


def test_high_impact_tools_always_need_approval():
    for t in ("page_owner", "request_rollback", "draft_status_page"):
        assert gate(t, "low_severity")[1] is True
    assert gate("link_to_incident", "security_privacy")[1] is True
    assert gate("create_ticket", "security_privacy")[1] is False


class Exploding:
    def classify(self, *a):
        raise TimeoutError("model timed out")


def test_llm_failure_falls_back_to_heuristic_and_stays_safe():
    r = IncidentReport("X1", "Customer saw another customer's invoice", "api", "2026-12-17T10:00:00Z")
    res = triage(r, OpsContext.load(), Exploding(), trace=False)
    assert res.classification.incident_type == "security_privacy"
    assert "fallback" in res.classification.rationale
    assert all(a.status != "executed" for a in res.actions if a.impact == "high")


def test_approval_flow_requires_named_human():
    r = IncidentReport("X2", "Login failures 20% of users since 09:40", "auth", "2026-12-17T10:05:00Z")
    res = triage(r, OpsContext.load(), HeuristicClassifier(), trace=False)
    pending = [a for a in res.actions if a.status == "pending_approval"]
    assert pending
    try:
        approve(res, pending[0].id, "", True, trace=False)
        assert False, "empty approver accepted"
    except ValueError:
        pass
    a = approve(res, pending[0].id, "on-call", False, trace=False)
    assert a.status == "denied"


class _Block:
    type = "text"
    text = ('{"incident_type": "regression", "urgency": "P2", "confidence": 1.4, "rationale": "after deploy",'
            ' "missing_information": [], "cited_evidence": ["DEP-7781", "MADE-UP"], "duplicate_of": null}')


class _Resp:
    stop_reason = "end_turn"
    content = [_Block()]


class FakeClient:
    def __init__(self):
        self.kwargs = None
        self.messages = self

    def create(self, **kw):
        self.kwargs = kw
        return _Resp()


def test_claude_classifier_parses_schema_output_and_policy_cleans_it():
    from triage.classifier import ClaudeClassifier
    fake = FakeClient()
    r = IncidentReport("X3", "Login failures 20% of users since 09:40", "auth", "2026-12-17T10:05:00Z")
    res = triage(r, OpsContext.load(), ClaudeClassifier(client=fake), trace=False)
    assert fake.kwargs["output_config"]["format"]["type"] == "json_schema"
    c = res.classification
    assert c.source == "llm" and c.confidence == 1.0
    assert "MADE-UP" not in c.cited_evidence and "DEP-7781" in c.cited_evidence
