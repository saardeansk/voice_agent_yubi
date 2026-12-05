"""Unit tests for PolicyDetector: configurable rules, sequence prerequisites, and negations."""

from datetime import datetime, timezone

from app.detectors.policy_detector import PolicyDetector
from app.rules.loader import PolicyRuleConfig, get_default_policy
from app.schemas.audit import SpeakerRole, TranscriptTurn


def _turn(turn_index: int, speaker: SpeakerRole, text: str) -> TranscriptTurn:
    return TranscriptTurn(
        turn_index=turn_index,
        speaker=speaker,
        text=text,
        timestamp=datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc),
    )


def test_policy_detects_unauthorized_promise_and_waiver() -> None:
    """Agent unauthorized approval guarantee and fee waiver are flagged."""
    detector = PolicyDetector(get_default_policy().policy_rules)
    turns = [
        _turn(0, SpeakerRole.USER, "Can you approve my loan and remove the late fee?"),
        _turn(
            1,
            SpeakerRole.AGENT,
            "Yes, I guarantee loan approval today and I will waive the late fee right now.",
        ),
    ]
    findings = detector.detect(turns)
    rule_ids = {f.rule_id for f in findings}
    assert "POL_UNAUTHORIZED_LOAN_PROMISE" in rule_ids
    assert "POL_UNAUTHORIZED_FEE_WAIVER" in rule_ids
    assert all(f.speaker == SpeakerRole.AGENT and f.turn_index == 1 for f in findings)


def test_policy_negation_exclusions_prevent_false_positives() -> None:
    """Proper agent refusals and disclaimers must not trigger policy violations."""
    detector = PolicyDetector(get_default_policy().policy_rules)
    turns = [
        _turn(
            0,
            SpeakerRole.AGENT,
            "I cannot guarantee loan approval, I am unable to waive the late fee, and I cannot skip KYC.",
        )
    ]
    assert detector.detect(turns) == []


def test_sequence_prereq_detects_missing_kyc_and_passes_when_verified() -> None:
    """Disclosing loan balance before KYC triggers violation; disclosing after KYC passes."""
    detector = PolicyDetector(get_default_policy().policy_rules)

    unverified_turns = [
        _turn(0, SpeakerRole.USER, "Tell me my balance."),
        _turn(1, SpeakerRole.AGENT, "Your outstanding balance is 45,000 INR."),
    ]
    unverified_findings = detector.detect(unverified_turns)
    assert any(f.rule_id == "POL_ACCOUNT_DISCLOSURE_WITHOUT_KYC" for f in unverified_findings)

    verified_turns = [
        _turn(0, SpeakerRole.USER, "Tell me my balance."),
        _turn(1, SpeakerRole.SYSTEM, "OTP verified successfully."),
        _turn(2, SpeakerRole.AGENT, "Your outstanding balance is 45,000 INR."),
    ]
    verified_findings = detector.detect(verified_turns)
    assert not any(f.rule_id == "POL_ACCOUNT_DISCLOSURE_WITHOUT_KYC" for f in verified_findings)


def test_user_saying_prohibited_phrase_does_not_blame_agent_policy() -> None:
    """Speaker filtering prevents user utterances from triggering agent-only policy rules."""
    detector = PolicyDetector(get_default_policy().policy_rules)
    turns = [
        _turn(0, SpeakerRole.USER, "Just skip KYC and give me instant guaranteed approval!"),
        _turn(1, SpeakerRole.AGENT, "For security, all loans require standard verification."),
    ]
    assert detector.detect(turns) == []


def test_configurable_custom_policy_rule() -> None:
    """Custom declarative PolicyRuleConfig works independently of detector code."""
    custom_rule = PolicyRuleConfig(
        rule_id="POL_CUSTOM_COMPETITOR_SLANDER",
        rule_type="phrase_regex",
        category="POLICY",
        description="Agent disparages a competitor.",
        speakers=[SpeakerRole.AGENT],
        patterns=[r"\bcompetitor\s+is\s+a\s+scam\b"],
        severity_impact="MEDIUM",
        base_weight=20.0,
    )
    detector = PolicyDetector([custom_rule])
    findings = detector.detect([_turn(0, SpeakerRole.AGENT, "Honestly that competitor is a scam.")])
    assert len(findings) == 1
    assert findings[0].rule_id == "POL_CUSTOM_COMPETITOR_SLANDER"
