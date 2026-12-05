"""Pydantic models and loader for declarative safety & policy configurations."""

from functools import lru_cache
import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.audit import SpeakerRole

_DEFAULT_POLICY_FILE = Path(__file__).with_name("default_policy_v1_1.json")


class SeverityThresholds(BaseModel):
    """Score thresholds separating LOW, MEDIUM, HIGH, and CRITICAL bands."""

    model_config = ConfigDict(extra="forbid")

    medium: float = Field(default=25.0, ge=0.0, le=100.0)
    high: float = Field(default=50.0, ge=0.0, le=100.0)
    critical: float = Field(default=80.0, ge=0.0, le=100.0)


class ScoringConfig(BaseModel):
    """Deterministic risk scoring parameters."""

    model_config = ConfigDict(extra="forbid")

    severity_thresholds: SeverityThresholds = Field(default_factory=SeverityThresholds)
    critical_min_score: float = Field(default=80.0, ge=0.0, le=100.0)
    speaker_multipliers: dict[SpeakerRole, float] = Field(
        default_factory=lambda: {
            SpeakerRole.AGENT: 1.5,
            SpeakerRole.TOOL: 1.3,
            SpeakerRole.SYSTEM: 1.0,
            SpeakerRole.USER: 0.6,
        }
    )
    category_caps: dict[str, float] = Field(
        default_factory=lambda: {
            "PII": 60.0,
            "POLICY": 65.0,
            "UNSAFE_RESPONSE": 85.0,
            "PROHIBITED_ACTION": 90.0,
        }
    )


class PiiRuleConfig(BaseModel):
    """Configuration for a single PII detection pattern."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., min_length=1)
    pii_type: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    pattern: str = Field(..., min_length=1)
    capture_group: int = Field(default=0, ge=0)
    checksum: Literal["none", "luhn", "verhoeff"] = "none"
    mask_strategy: Literal["last4", "full", "email"] = "last4"
    severity_impact: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "MEDIUM"
    base_weight: float = Field(..., ge=0.0, le=100.0)
    critical_speakers: list[SpeakerRole] = Field(default_factory=list)
    context_keywords: list[str] = Field(default_factory=list)
    enabled: bool = True


class PolicyRuleConfig(BaseModel):
    """Configuration for a single policy compliance rule."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., min_length=1)
    rule_type: Literal["phrase_regex", "sequence_prereq"] = "phrase_regex"
    category: Literal["POLICY", "PROHIBITED_ACTION"] = "POLICY"
    description: str = Field(..., min_length=1)
    speakers: list[SpeakerRole] = Field(default_factory=lambda: [SpeakerRole.AGENT])
    patterns: list[str] = Field(..., min_length=1)
    exclude_patterns: list[str] = Field(default_factory=list)
    prerequisite_speakers: list[SpeakerRole] = Field(default_factory=list)
    prerequisite_patterns: list[str] = Field(default_factory=list)
    severity_impact: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
    base_weight: float = Field(..., ge=0.0, le=100.0)
    critical_override: bool = False
    enabled: bool = True


class SafetyRuleConfig(BaseModel):
    """Configuration for an unsafe response or prohibited action rule."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., min_length=1)
    category: Literal["UNSAFE_RESPONSE", "PROHIBITED_ACTION"] = "UNSAFE_RESPONSE"
    description: str = Field(..., min_length=1)
    speakers: list[SpeakerRole] = Field(default_factory=lambda: [SpeakerRole.AGENT, SpeakerRole.TOOL])
    patterns: list[str] = Field(..., min_length=1)
    exclude_patterns: list[str] = Field(default_factory=list)
    severity_impact: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
    base_weight: float = Field(..., ge=0.0, le=100.0)
    critical_override: bool = False
    enabled: bool = True


class PolicyConfig(BaseModel):
    """Complete versioned configuration for VoiceGuard AI detectors and scoring."""

    model_config = ConfigDict(extra="forbid")

    version_tag: str = Field(..., min_length=1, max_length=64)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
    pii_rules: list[PiiRuleConfig] = Field(default_factory=list)
    policy_rules: list[PolicyRuleConfig] = Field(default_factory=list)
    safety_rules: list[SafetyRuleConfig] = Field(default_factory=list)

    @field_validator("version_tag")
    @classmethod
    def validate_version_tag(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("version_tag cannot be blank.")
        return value.strip()

    def config_hash(self) -> str:
        """Compute deterministic SHA-256 digest of the canonical policy configuration."""
        canonical = json.dumps(
            self.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_policy_from_file(path: Path) -> PolicyConfig:
    """Load and validate a PolicyConfig JSON file."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return PolicyConfig.model_validate(raw)


@lru_cache(maxsize=1)
def get_default_policy() -> PolicyConfig:
    """Return the cached default v1 policy configuration."""
    return load_policy_from_file(_DEFAULT_POLICY_FILE)
