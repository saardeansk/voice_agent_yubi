"""Shared internal models used across detectors and risk scoring."""

from dataclasses import dataclass

from app.schemas.audit import SpeakerRole


@dataclass(frozen=True)
class RawFinding:
    """Deterministic, pre-scored finding emitted by an individual detector.

    Attributes:
        rule_id: Unique rule identifier from the active PolicyConfig.
        category: One of PII, POLICY, UNSAFE_RESPONSE, PROHIBITED_ACTION.
        severity_impact: Intrinsic rule severity (LOW, MEDIUM, HIGH, CRITICAL).
        critical_override: Forces overall audit severity to CRITICAL when True.
        base_weight: Unmultiplied rule risk weight.
        turn_index: Zero-based index of the offending transcript turn.
        speaker: Speaker responsible for the turn.
        start_offset: Character start index in the original turn text.
        end_offset: Exclusive character end index in the original turn text.
        masked_excerpt: Redacted contextual snippet safe for persistence and APIs.
        explanation: Human-readable reason explaining why the rule triggered.
        entity_fingerprint: Salted/SHA-256 digest used for duplicate dampening without
            storing raw sensitive values.
    """

    rule_id: str
    category: str
    severity_impact: str
    critical_override: bool
    base_weight: float
    turn_index: int
    speaker: SpeakerRole
    start_offset: int
    end_offset: int
    masked_excerpt: str
    explanation: str
    entity_fingerprint: str
