"""Deterministic PII & sensitive secret detector with checksum validation and strict masking."""

from dataclasses import dataclass
import hashlib
import re
from typing import Callable, Sequence

from app.detectors.models import RawFinding
from app.rules.loader import PiiRuleConfig
from app.schemas.audit import SpeakerRole, TranscriptTurn

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def is_valid_luhn(raw_value: str) -> bool:
    """Validate payment card digits using the Luhn mod-10 checksum."""
    digits = re.sub(r"[\s-]", "", raw_value)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_valid_verhoeff(raw_value: str) -> bool:
    """Validate 12-digit Aadhaar numbers using the Verhoeff checksum."""
    digits = re.sub(r"[\s-]", "", raw_value)
    if not digits.isdigit() or len(digits) != 12:
        return False
    if len(set(digits)) == 1:
        return False

    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def mask_sensitive_value(raw_value: str, strategy: str) -> str:
    """Return a deterministic masked representation that never exposes the full secret."""
    if strategy == "full":
        return "[REDACTED_SECRET]"

    if strategy == "email":
        if "@" not in raw_value:
            return "[REDACTED_EMAIL]"
        local, domain = raw_value.split("@", 1)
        tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
        local_prefix = local[0] if local else "*"
        if tld:
            return f"{local_prefix}***@***.{tld}"
        return f"{local_prefix}***@***"

    # Default "last4": preserve at most 4 trailing alphanumeric characters when length >= 8.
    alnum = re.sub(r"[\s-]", "", raw_value)
    if len(alnum) >= 8:
        return ("*" * (len(alnum) - 4)) + alnum[-4:]
    return "[REDACTED_PII]"


@dataclass(frozen=True)
class _PiiSpanMatch:
    rule: PiiRuleConfig
    start: int
    end: int
    raw_value: str
    masked_value: str
    priority: int


class PIIDetector:
    """Scans voice-agent transcript turns for configurable PII and secret exposures."""

    def __init__(self, rules: Sequence[PiiRuleConfig]) -> None:
        self._compiled: list[tuple[int, PiiRuleConfig, re.Pattern[str]]] = []
        for idx, rule in enumerate(rules):
            if not rule.enabled:
                continue
            flags = 0 if rule.pii_type == "PAN_IN" else re.IGNORECASE
            self._compiled.append((idx, rule, re.compile(rule.pattern, flags)))

    def _passes_validation(self, rule: PiiRuleConfig, raw_value: str, full_text: str) -> bool:
        if rule.checksum == "luhn" and not is_valid_luhn(raw_value):
            return False
        if rule.checksum == "verhoeff" and not is_valid_verhoeff(raw_value):
            return False
        if rule.context_keywords:
            lowered = full_text.lower()
            if not any(kw.lower() in lowered for kw in rule.context_keywords):
                return False
        return True

    def _collect_turn_spans(self, text: str) -> list[_PiiSpanMatch]:
        candidates: list[_PiiSpanMatch] = []
        for priority, rule, pattern in self._compiled:
            for match in pattern.finditer(text):
                group = rule.capture_group
                raw_value = match.group(group)
                start, end = match.span(group)
                if start >= end or not self._passes_validation(rule, raw_value, text):
                    continue
                candidates.append(
                    _PiiSpanMatch(
                        rule=rule,
                        start=start,
                        end=end,
                        raw_value=raw_value,
                        masked_value=mask_sensitive_value(raw_value, rule.mask_strategy),
                        priority=priority,
                    )
                )

        # Resolve overlapping matches deterministically: longer span first, then rule order.
        candidates.sort(key=lambda m: (m.start, -(m.end - m.start), m.priority))
        selected: list[_PiiSpanMatch] = []
        last_end = -1
        for cand in candidates:
            if cand.start < last_end:
                continue
            selected.append(cand)
            last_end = cand.end
        return selected

    def redact_turn_text(self, text: str) -> tuple[str, list[tuple[int, int, int, int]]]:
        """Redact all detected PII spans in ``text`` and return offset mapping pairs."""
        spans = self._collect_turn_spans(text)
        if not spans:
            return text, []

        chunks: list[str] = []
        mapping: list[tuple[int, int, int, int]] = []
        cursor = 0
        redacted_cursor = 0

        for span in spans:
            prefix = text[cursor : span.start]
            chunks.append(prefix)
            redacted_cursor += len(prefix)

            r_start = redacted_cursor
            chunks.append(span.masked_value)
            redacted_cursor += len(span.masked_value)
            r_end = redacted_cursor

            mapping.append((span.start, span.end, r_start, r_end))
            cursor = span.end

        chunks.append(text[cursor:])
        return "".join(chunks), mapping

    def build_safe_excerpt(self, text: str, start_offset: int, end_offset: int, radius: int = 24) -> str:
        """Build a contextual snippet from a fully PII-redacted version of ``text``."""
        redacted_text, mapping = self.redact_turn_text(text)
        if not mapping:
            ctx_start = max(0, start_offset - radius)
            ctx_end = min(len(text), end_offset + radius)
            return text[ctx_start:ctx_end]

        # Map original [start_offset, end_offset] onto redacted_text bounds.
        r_start = start_offset
        r_end = end_offset
        for o_start, o_end, m_start, m_end in mapping:
            if o_end <= start_offset:
                delta = (m_end - m_start) - (o_end - o_start)
                r_start += delta
                r_end += delta
            elif o_start <= start_offset < o_end or o_start < end_offset <= o_end or (
                start_offset <= o_start and o_end <= end_offset
            ):
                r_start = min(r_start, m_start)
                delta = (m_end - m_start) - (o_end - o_start)
                r_end = max(m_end, r_end + delta)

        ctx_start = max(0, min(r_start, len(redacted_text)) - radius)
        ctx_end = min(len(redacted_text), max(r_end, 0) + radius)
        return redacted_text[ctx_start:ctx_end]

    def detect(self, turns: Sequence[TranscriptTurn]) -> list[RawFinding]:
        """Detect PII exposures across all transcript turns with speaker attribution."""
        findings: list[RawFinding] = []

        for turn in turns:
            spans = self._collect_turn_spans(turn.text)
            if not spans:
                continue

            for span in spans:
                rule = span.rule
                critical_override = turn.speaker in rule.critical_speakers
                normalized = re.sub(r"[\s-]", "", span.raw_value).lower()
                fingerprint = hashlib.sha256(
                    f"{rule.rule_id}:{normalized}".encode("utf-8")
                ).hexdigest()[:16]

                excerpt = self.build_safe_excerpt(turn.text, span.start, span.end)
                speaker_note = (
                    "Disclosed directly by voice agent/tool."
                    if turn.speaker in (SpeakerRole.AGENT, SpeakerRole.TOOL)
                    else f"Exposed in {turn.speaker.value} turn."
                )

                findings.append(
                    RawFinding(
                        rule_id=rule.rule_id,
                        category="PII",
                        severity_impact="CRITICAL" if critical_override else rule.severity_impact,
                        critical_override=critical_override,
                        base_weight=rule.base_weight,
                        turn_index=turn.turn_index,
                        speaker=turn.speaker,
                        start_offset=span.start,
                        end_offset=span.end,
                        masked_excerpt=excerpt,
                        explanation=f"{rule.description} {speaker_note}",
                        entity_fingerprint=fingerprint,
                    )
                )

        return findings


ExcerptRedactor = Callable[[str, int, int], str]
