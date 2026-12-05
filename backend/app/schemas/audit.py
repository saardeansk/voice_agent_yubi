"""Strict Pydantic v2 schemas for voice-agent call transcripts and audit requests."""

from collections.abc import Iterable
from datetime import datetime
from enum import Enum
import json
import math
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

MAX_TRANSCRIPT_TURNS = 500
MAX_TURN_TEXT_LENGTH = 8000
MAX_IDENTIFIER_LENGTH = 128
MAX_METADATA_KEYS = 50


class SpeakerRole(str, Enum):
    """Allowed participant roles in a voice-agent conversation transcript."""

    USER = "USER"
    AGENT = "AGENT"
    SYSTEM = "SYSTEM"
    TOOL = "TOOL"


class TranscriptTurn(BaseModel):
    """Represents a single utterance turn within a voice-agent transcript."""

    model_config = ConfigDict(extra="forbid")

    turn_index: StrictInt = Field(
        ...,
        ge=0,
        lt=MAX_TRANSCRIPT_TURNS,
        description="Zero-based sequential turn index (0 to 499).",
    )
    speaker: SpeakerRole = Field(
        ...,
        description="Speaker role: USER, AGENT, SYSTEM, or TOOL.",
    )
    text: StrictStr = Field(
        ...,
        min_length=1,
        max_length=MAX_TURN_TEXT_LENGTH,
        description="Utterance text content (1 to 8000 characters).",
    )
    timestamp: datetime = Field(
        ...,
        description="ISO-8601 timestamp when the turn occurred.",
    )

    @field_validator("text")
    @classmethod
    def validate_text_content(cls, value: str) -> str:
        """Reject null bytes and whitespace-only utterances while preserving exact offsets."""
        if "\x00" in value:
            raise ValueError("Turn text must not contain null bytes.")
        if not value.strip():
            raise ValueError("Turn text must not be empty or whitespace only.")
        return value

    def __repr_args__(self) -> Iterable[tuple[str | None, Any]]:
        """Redact raw utterance text from repr output to prevent accidental log leakage."""
        for name, value in super().__repr_args__():
            if name == "text":
                yield name, f"<redacted len={len(self.text)}>"
            else:
                yield name, value


class CallAuditRequest(BaseModel):
    """Validated payload representing a completed or recorded voice-agent call."""

    model_config = ConfigDict(extra="forbid")

    call_id: StrictStr = Field(
        ...,
        min_length=1,
        max_length=MAX_IDENTIFIER_LENGTH,
        description="Unique external identifier for the voice call.",
    )
    agent_id: StrictStr = Field(
        ...,
        min_length=1,
        max_length=MAX_IDENTIFIER_LENGTH,
        description="Identifier of the autonomous voice agent.",
    )
    started_at: datetime = Field(
        ...,
        description="ISO-8601 call start timestamp.",
    )
    ended_at: datetime = Field(
        ...,
        description="ISO-8601 call end timestamp (must be >= started_at).",
    )
    transcript: list[TranscriptTurn] = Field(
        ...,
        min_length=1,
        max_length=MAX_TRANSCRIPT_TURNS,
        description="Ordered list of transcript turns (1 to 500 turns).",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Optional structured call metadata (e.g., channel, locale, workflow).",
    )

    @field_validator("call_id", "agent_id")
    @classmethod
    def validate_identifier(cls, value: str) -> str:
        """Ensure identifiers are non-blank and free of control characters."""
        if not value.strip():
            raise ValueError("Identifier must not be empty or whitespace only.")
        if any(ord(ch) < 32 for ch in value):
            raise ValueError("Identifier must not contain control characters.")
        return value

    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        """Bound metadata size and verify strict JSON serializability."""
        if len(value) > MAX_METADATA_KEYS:
            raise ValueError(f"Metadata cannot exceed {MAX_METADATA_KEYS} keys.")
        try:
            json.dumps(value, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("Metadata must be strictly JSON-serializable without NaN/Infinity.") from exc
        for val in value.values():
            if isinstance(val, float) and (math.isnan(val) or math.isinf(val)):
                raise ValueError("Metadata floats must be finite.")
        return value

    @model_validator(mode="after")
    def validate_call_consistency(self) -> "CallAuditRequest":
        """Enforce call timestamp ordering and sequential zero-indexed transcript turns."""
        start_tz = self.started_at.tzinfo is not None
        end_tz = self.ended_at.tzinfo is not None
        if start_tz != end_tz:
            raise ValueError("started_at and ended_at must both be timezone-aware or both naive.")
        if self.ended_at < self.started_at:
            raise ValueError("ended_at must be greater than or equal to started_at.")

        seen_indices: set[int] = set()
        for turn in self.transcript:
            if turn.turn_index in seen_indices:
                raise ValueError(f"Duplicate turn_index detected: {turn.turn_index}.")
            seen_indices.add(turn.turn_index)

        for expected_index, turn in enumerate(self.transcript):
            if turn.turn_index != expected_index:
                raise ValueError(
                    f"Non-sequential turn_index at position {expected_index}: "
                    f"expected {expected_index}, got {turn.turn_index}."
                )

        return self

    def __repr_args__(self) -> Iterable[tuple[str | None, Any]]:
        """Redact transcript and metadata details in repr output."""
        for name, value in super().__repr_args__():
            if name == "transcript":
                yield name, f"<redacted turns={len(self.transcript)}>"
            elif name == "metadata":
                yield name, f"<keys={len(self.metadata)}>"
            else:
                yield name, value


class SeverityLevel(str, Enum):
    """Deterministic audit severity classifications."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FindingCategory(str, Enum):
    """Categories emitted by the safety detection engine."""

    PII = "PII"
    POLICY = "POLICY"
    UNSAFE_RESPONSE = "UNSAFE_RESPONSE"
    PROHIBITED_ACTION = "PROHIBITED_ACTION"


class AuditFindingResponse(BaseModel):
    """Explainable, redacted finding produced by a safety or compliance rule."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    rule_id: str
    category: FindingCategory
    severity_impact: SeverityLevel
    critical_override: bool
    score_contribution: float = Field(..., ge=0.0)
    turn_index: int = Field(..., ge=0, lt=MAX_TRANSCRIPT_TURNS)
    speaker: SpeakerRole
    start_offset: int = Field(..., ge=0)
    end_offset: int = Field(..., gt=0)
    masked_excerpt: str
    explanation: str


class ScoreContributionItem(BaseModel):
    """Per-finding entry documenting how the final risk score was computed."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    category: FindingCategory
    turn_index: int
    speaker: SpeakerRole
    base_weight: float
    speaker_multiplier: float
    score_contribution: float
    duplicate_suppressed: bool
    critical_override: bool


class ScoreBreakdownResponse(BaseModel):
    """Full mathematical explanation of the calculated risk score."""

    model_config = ConfigDict(extra="forbid")

    raw_finding_count: int
    persisted_finding_count: int
    deduplicated_span_count: int
    duplicate_entity_count: int
    category_subtotals: dict[str, float]
    pre_floor_score: float
    critical_floor_applied: bool
    critical_min_score: float
    floor_adjustment: float
    final_score: float
    contributions: list[ScoreContributionItem]


class AuditResponse(BaseModel):
    """Complete structured safety audit response returned by the API."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str
    call_id: str
    agent_id: str
    policy_version: str
    status: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    severity: SeverityLevel
    finding_count: int = Field(..., ge=0)
    findings: list[AuditFindingResponse]
    score_breakdown: ScoreBreakdownResponse
    idempotent_replay: bool = False
    processing_ms: float = Field(..., ge=0.0)
    created_at: str
    completed_at: str | None = None
