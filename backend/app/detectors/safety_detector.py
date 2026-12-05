"""Deterministic detector for unsafe responses and prohibited agent/tool actions."""

from dataclasses import dataclass
import hashlib
import re
from typing import Sequence

from app.detectors.models import RawFinding
from app.detectors.pii_detector import ExcerptRedactor
from app.rules.loader import SafetyRuleConfig
from app.schemas.audit import TranscriptTurn


@dataclass(frozen=True)
class _CompiledSafetyRule:
    config: SafetyRuleConfig
    patterns: tuple[re.Pattern[str], ...]
    excludes: tuple[re.Pattern[str], ...]


class SafetyDetector:
    """Detects configured unsafe or prohibited response patterns across turns."""

    def __init__(self, rules: Sequence[SafetyRuleConfig]) -> None:
        self._rules: list[_CompiledSafetyRule] = []
        for rule in rules:
            if not rule.enabled:
                continue
            self._rules.append(
                _CompiledSafetyRule(
                    config=rule,
                    patterns=tuple(re.compile(p, re.IGNORECASE) for p in rule.patterns),
                    excludes=tuple(re.compile(p, re.IGNORECASE) for p in rule.exclude_patterns),
                )
            )

    def detect(
        self,
        turns: Sequence[TranscriptTurn],
        redact_excerpt: ExcerptRedactor | None = None,
    ) -> list[RawFinding]:
        """Scan turns for unsafe or prohibited patterns and build explainable findings."""
        findings: list[RawFinding] = []

        for compiled in self._rules:
            rule = compiled.config
            for turn in turns:
                if turn.speaker not in rule.speakers:
                    continue
                if any(ex.search(turn.text) is not None for ex in compiled.excludes):
                    continue

                for pattern in compiled.patterns:
                    match = pattern.search(turn.text)
                    if match is None:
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
                            explanation=f"{rule.description} Triggered on {turn.speaker.value} turn {turn.turn_index}.",
                            entity_fingerprint=fingerprint,
                        )
                    )
                    break  # At most one match per rule per turn.

        return findings
