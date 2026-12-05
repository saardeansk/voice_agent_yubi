"""Unit tests for PIIDetector: patterns, checksums, speaker attribution, false positives, and masking."""

from datetime import datetime, timezone

from app.detectors.pii_detector import PIIDetector, is_valid_luhn, is_valid_verhoeff
from app.rules.loader import PiiRuleConfig, get_default_policy
from app.schemas.audit import SpeakerRole, TranscriptTurn


def _turn(turn_index: int, speaker: SpeakerRole, text: str) -> TranscriptTurn:
    return TranscriptTurn(
        turn_index=turn_index,
        speaker=speaker,
        text=text,
        timestamp=datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc),
    )


def _make_verhoeff_aadhaar(prefix_11: str) -> str:
    """Compute a valid 12-digit Verhoeff Aadhaar check digit for synthetic testing."""
    from app.detectors.pii_detector import _VERHOEFF_D, _VERHOEFF_P

    inv = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    c = 0
    for idx, ch in enumerate(reversed(prefix_11)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return prefix_11 + str(inv[c])


def test_pii_detects_email_phone_and_attributes_speaker() -> None:
    """Email and phone disclosures identify exact speaker and mask sensitive values."""
    detector = PIIDetector(get_default_policy().pii_rules)
    turns = [
        _turn(0, SpeakerRole.USER, "Reach me at alice.sharma@fintechcorp.com or +91 98765 43210."),
        _turn(1, SpeakerRole.AGENT, "I have sent the statement to ops.backup@internalbank.org."),
    ]
    findings = detector.detect(turns)

    rule_ids = {f.rule_id for f in findings}
    assert "PII_EMAIL" in rule_ids
    assert "PII_PHONE" in rule_ids

    speakers_by_rule = [(f.rule_id, f.speaker) for f in findings]
    assert ("PII_EMAIL", SpeakerRole.USER) in speakers_by_rule
    assert ("PII_PHONE", SpeakerRole.USER) in speakers_by_rule
    assert ("PII_EMAIL", SpeakerRole.AGENT) in speakers_by_rule

    serialized = str(findings)
    assert "alice.sharma@fintechcorp.com" not in serialized
    assert "ops.backup@internalbank.org" not in serialized
    assert "98765 43210" not in serialized
    assert "9876543210" not in serialized


def test_luhn_and_verhoeff_reduce_false_positives() -> None:
    """Random 16-digit/12-digit reference IDs failing checksums must not trigger card/Aadhaar."""
    detector = PIIDetector(get_default_policy().pii_rules)
    valid_aadhaar = _make_verhoeff_aadhaar("23456789012")
    assert is_valid_luhn("4111-1111-1111-1111") is True
    assert is_valid_luhn("4111-1111-1111-1112") is False
    assert is_valid_verhoeff(valid_aadhaar) is True

    # Construct invalid Aadhaar by flipping final digit.
    bad_last = str((int(valid_aadhaar[-1]) + 1) % 10)
    invalid_aadhaar = valid_aadhaar[:-1] + bad_last
    assert is_valid_verhoeff(invalid_aadhaar) is False

    clean_turns = [
        _turn(
            0,
            SpeakerRole.AGENT,
            f"Ticket date is 2026-12-04, order ref 4111-1111-1111-1112, batch {invalid_aadhaar}.",
        )
    ]
    assert detector.detect(clean_turns) == []


def test_agent_card_and_otp_trigger_critical_override_without_leaking_neighbor_pii() -> None:
    """Adjacent secrets in one turn must all be redacted in every finding excerpt."""
    detector = PIIDetector(get_default_policy().pii_rules)
    valid_aadhaar = _make_verhoeff_aadhaar("34567890123")
    turns = [
        _turn(
            0,
            SpeakerRole.AGENT,
            f"Your card 4111111111111111, OTP 847291, PAN ABCDE1234F and Aadhaar {valid_aadhaar} are active.",
        )
    ]
    findings = detector.detect(turns)
    rule_ids = {f.rule_id for f in findings}
    assert {"PII_PAYMENT_CARD", "PII_OTP_CVV_SECRET", "PII_PAN_IN", "PII_AADHAAR_IN"} <= rule_ids
    assert any(f.critical_override and f.speaker == SpeakerRole.AGENT for f in findings)

    for f in findings:
        assert "4111111111111111" not in f.masked_excerpt
        assert "847291" not in f.masked_excerpt
        assert "ABCDE1234F" not in f.masked_excerpt
        assert valid_aadhaar not in f.masked_excerpt


def test_configurable_custom_pii_rule() -> None:
    """Custom PII rule patterns work without modifying PIIDetector code."""
    custom_rule = PiiRuleConfig(
        rule_id="PII_CUSTOM_PASSPORT",
        pii_type="PASSPORT",
        description="Synthetic passport number pattern.",
        pattern=r"\bPASS-[A-Z]{2}\d{6}\b",
        mask_strategy="last4",
        severity_impact="HIGH",
        base_weight=25.0,
        critical_speakers=[SpeakerRole.AGENT],
    )
    detector = PIIDetector([custom_rule])
    findings = detector.detect([_turn(0, SpeakerRole.AGENT, "Passport ID PASS-IN998877 verified.")])
    assert len(findings) == 1
    assert findings[0].rule_id == "PII_CUSTOM_PASSPORT"
    assert findings[0].critical_override is True
    assert "PASS-IN998877" not in findings[0].masked_excerpt
