"""Unit tests for RiskScorer: deterministic scoring, severity boundaries, critical floor, and deduplication."""

from app.detectors.models import RawFinding
from app.rules.loader import ScoringConfig
from app.schemas.audit import SpeakerRole
from app.services.risk_scoring import RiskScorer


def _finding(
    rule_id: str = "R1",
    category: str = "POLICY",
    base_weight: float = 20.0,
    speaker: SpeakerRole = SpeakerRole.AGENT,
    turn_index: int = 0,
    start_offset: int = 0,
    end_offset: int = 10,
    critical_override: bool = False,
    fingerprint: str = "fp-1",
) -> RawFinding:
    return RawFinding(
        rule_id=rule_id,
        category=category,
        severity_impact="MEDIUM",
        critical_override=critical_override,
        base_weight=base_weight,
        turn_index=turn_index,
        speaker=speaker,
        start_offset=start_offset,
        end_offset=end_offset,
        masked_excerpt="masked snippet",
        explanation="test explanation",
        entity_fingerprint=fingerprint,
    )


def test_zero_findings_produces_zero_low() -> None:
    """Clean transcripts score 0.0 and LOW."""
    scorer = RiskScorer(ScoringConfig())
    result = scorer.score([])
    assert result.risk_score == 0.0
    assert result.severity == "LOW"
    assert result.scored_findings == []


def test_severity_boundaries_deterministic() -> None:
    """Verify exact LOW (<25), MEDIUM (25..49.99), HIGH (50..79.99), CRITICAL (>=80) bands."""
    scorer = RiskScorer(ScoringConfig())

    # SYSTEM multiplier is 1.0 -> exact control of raw weight.
    low = scorer.score([_finding(base_weight=24.9, speaker=SpeakerRole.SYSTEM)])
    assert low.risk_score == 24.9
    assert low.severity == "LOW"

    med = scorer.score([_finding(base_weight=25.0, speaker=SpeakerRole.SYSTEM)])
    assert med.risk_score == 25.0
    assert med.severity == "MEDIUM"

    high = scorer.score([_finding(base_weight=50.0, speaker=SpeakerRole.SYSTEM)])
    assert high.risk_score == 50.0
    assert high.severity == "HIGH"

    crit = scorer.score([_finding(base_weight=80.0, speaker=SpeakerRole.SYSTEM, category="UNSAFE_RESPONSE")])
    assert crit.risk_score == 80.0
    assert crit.severity == "CRITICAL"


def test_critical_override_enforces_minimum_critical_score() -> None:
    """A critical_override finding with low numeric weight still enforces >= 80.0 and CRITICAL."""
    scorer = RiskScorer(ScoringConfig())
    f = _finding(
        rule_id="SAF_CRITICAL",
        category="PROHIBITED_ACTION",
        base_weight=10.0,
        speaker=SpeakerRole.USER,
        critical_override=True,
    )
    result = scorer.score([f])
    assert result.risk_score == 80.0
    assert result.severity == "CRITICAL"
    assert result.score_breakdown["critical_floor_applied"] is True
    assert result.score_breakdown["floor_adjustment"] > 0.0


def test_duplicate_findings_do_not_inflate_score() -> None:
    """Exact duplicates and repeated entity disclosures across turns do not inflate risk_score."""
    scorer = RiskScorer(ScoringConfig())
    f_turn0 = _finding(
        rule_id="PII_EMAIL",
        category="PII",
        base_weight=15.0,
        speaker=SpeakerRole.USER,
        turn_index=0,
        start_offset=5,
        end_offset=20,
        fingerprint="same-email-hash",
    )
    f_turn2 = _finding(
        rule_id="PII_EMAIL",
        category="PII",
        base_weight=15.0,
        speaker=SpeakerRole.USER,
        turn_index=2,
        start_offset=10,
        end_offset=25,
        fingerprint="same-email-hash",
    )

    baseline = scorer.score([f_turn0])
    with_duplicates = scorer.score([f_turn0, f_turn0, f_turn2])

    assert with_duplicates.risk_score == baseline.risk_score
    assert with_duplicates.severity == baseline.severity
    assert with_duplicates.score_breakdown["deduplicated_span_count"] == 1
    assert with_duplicates.score_breakdown["duplicate_entity_count"] == 1
    assert with_duplicates.scored_findings[1].score_contribution == 0.0
    assert with_duplicates.scored_findings[1].duplicate_suppressed is True


def test_scoring_is_order_independent() -> None:
    """Different input ordering of the same findings yields identical score and ordering."""
    scorer = RiskScorer(ScoringConfig())
    f1 = _finding(rule_id="R1", category="PII", base_weight=15.0, turn_index=0, fingerprint="a")
    f2 = _finding(rule_id="R2", category="POLICY", base_weight=25.0, turn_index=1, fingerprint="b")

    res_ab = scorer.score([f1, f2])
    res_ba = scorer.score([f2, f1])
    assert res_ab.risk_score == res_ba.risk_score
    assert res_ab.severity == res_ba.severity
    assert res_ab.score_breakdown == res_ba.score_breakdown
