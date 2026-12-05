"""Configurable policy violation detector for single-turn and cross-turn rules."""

from dataclasses import dataclass
import hashlib
import re
from typing import Sequence

from app.detectors.models import RawFinding
from app.detectors.pii_detector import ExcerptRedactor
from app.rules.loader import PolicyRuleConfig
from app.schemas.audit import TranscriptTurn


@dataclass(frozen=True)
class _CompiledPolicyRule:
    config: PolicyRuleConfig
    patterns: tuple[re.Pattern[str], ...]
    excludes: tuple[re.Pattern[str], ...]
    prereq_patterns: tuple[re.Pattern[str], ...]


class PolicyDetector:
    """Evaluates declarative policy rules separated from detection logic."""

    def __init__(self, rules: Sequence[PolicyRuleConfig]) -> None:
        self._rules: list[_CompiledPolicyRule] = []
        for rule in rules:
            if not rule.enabled:
                continue
            self._rules.append(
                _CompiledPolicyRule(
                    config=rule,
                    patterns=tuple(re.compile(p, re.IGNORECASE) for p in rule.patterns),
                    excludes=tuple(re.compile(p, re.IGNORECASE) for p in rule.exclude_patterns),
                    prereq_patterns=tuple(
                        re.compile(p, re.IGNORECASE) for p in rule.prerequisite_patterns
                    ),
                )
            )

    @staticmethod
    def _is_excluded(text: str, excludes: tuple[re.Pattern[str], ...]) -> bool:
        return any(pattern.search(text) is not None for pattern in excludes)

    @staticmethod
    def _first_match(text: str, patterns: tuple[re.Pattern[str], ...]) -> re.Match[str] | None:
        for pattern in patterns:
            match = pattern.search(text)
            if match is not None:
                return match
        return None

    def detect(
        self,
        turns: Sequence[TranscriptTurn],
        redact_excerpt: ExcerptRedactor | None = None,
    ) -> list[RawFinding]:
        """Evaluate all enabled policy rules across ``turns``."""
        findings: list[RawFinding] = []

        for compiled in self._rules:
            rule = compiled.config
            prereq_satisfied = rule.rule_type != "sequence_prereq"

            for turn in turns:
                if (
                    rule.rule_type == "sequence_prereq"
                    and not prereq_satisfied
                    and turn.speaker in rule.prerequisite_speakers
                    and self._first_match(turn.text, compiled.prereq_patterns) is not None
                ):
                    prereq_satisfied = True

                if turn.speaker not in rule.speakers:
                    continue
                if self._is_excluded(turn.text, compiled.excludes):
                    continue

                match = self._first_match(turn.text, compiled.patterns)
                if match is None:
                    continue

                if rule.rule_type == "sequence_prereq" and prereq_satisfied:
                    continue

                start, end = match.span()
                if redact_excerpt is not None:
                    excerpt = redact_excerpt(turn.text, start, end)
                else:
                    ctx_start = max(0, start - 24)
                    ctx_end = min(len(turn.text), end + 24)
                    excerpt = turn.text[ctx_start:ctx_end]

                normalized_phrase = " ".join(match.group(0).lower().split())
                fingerprint = hashlib.sha256(
                    f"{rule.rule_id}:{normalized_phrase}".encode("utf-8")
                ).hexdigest()[:16]

                findings.append(
                    RawFinding(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity_impact=rule.severity_impact,
                        critical_override=rule.critical_override,
                        base_weight=rule.base_weight,
                        turn_index=turn.turn_index,
                        speaker=turn.speaker,
                        start_offset=start,
                        end_offset=end,
                        masked_excerpt=excerpt,
                        explanation=rule.description,
                        entity_fingerprint=fingerprint,
                    )
                )

        return findings
