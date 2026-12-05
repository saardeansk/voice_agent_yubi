"""Deterministic, explainable risk scoring and severity classification."""

from dataclasses import dataclass
from typing import Any, Literal, Sequence

from app.detectors.models import RawFinding
from app.rules.loader import ScoringConfig

SeverityLabel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


@dataclass(frozen=True)
class ScoredFinding:
    """A deduplicated finding paired with its effective risk score contribution."""

    finding: RawFinding
    score_contribution: float
    duplicate_suppressed: bool


@dataclass(frozen=True)
class ScoringResult:
    """Complete deterministic risk calculation and explainability breakdown."""

    risk_score: float
    severity: SeverityLabel
    scored_findings: list[ScoredFinding]
    score_breakdown: dict[str, Any]


class RiskScorer:
    """Computes bounded [0, 100] risk scores with duplicate protection and critical floors."""

    def __init__(self, config: ScoringConfig) -> None:
        self._config = config

    def _classify_severity(self, risk_score: float, has_critical_override: bool) -> SeverityLabel:
        if has_critical_override:
            return "CRITICAL"
        thresholds = self._config.severity_thresholds
        if risk_score >= thresholds.critical:
            return "CRITICAL"
        if risk_score >= thresholds.high:
            return "HIGH"
        if risk_score >= thresholds.medium:
            return "MEDIUM"
        return "LOW"

    def score(self, findings: Sequence[RawFinding]) -> ScoringResult:
        """Deterministically score findings without allowing duplicate score inflation."""
        ordered = sorted(
            findings,
            key=lambda f: (f.turn_index, f.start_offset, f.end_offset, f.rule_id, f.speaker.value),
        )

        # 1. Collapse exact span duplicates (same rule, turn, and character offsets).
        seen_spans: set[tuple[str, int, int, int]] = set()
        unique_span_findings: list[RawFinding] = []
        deduplicated_span_count = 0

        for item in ordered:
            span_key = (item.rule_id, item.turn_index, item.start_offset, item.end_offset)
            if span_key in seen_spans:
                deduplicated_span_count += 1
                continue
            seen_spans.add(span_key)
            unique_span_findings.append(item)

        # 2. Prevent repeated disclosures of the same entity/rule/speaker from inflating scores.
        seen_entities: set[tuple[str, str, str]] = set()
        category_totals: dict[str, float] = {}
        scored_findings: list[ScoredFinding] = []
        duplicate_entity_count = 0
        has_critical_override = False
        contributions: list[dict[str, Any]] = []

        for item in unique_span_findings:
            if item.critical_override:
                has_critical_override = True

            entity_key = (item.rule_id, item.speaker.value, item.entity_fingerprint)
            multiplier = float(self._config.speaker_multipliers.get(item.speaker, 1.0))

            if entity_key in seen_entities:
                duplicate_entity_count += 1
                scored_findings.append(
                    ScoredFinding(
                        finding=item,
                        score_contribution=0.0,
                        duplicate_suppressed=True,
                    )
                )
                contributions.append(
                    {
                        "rule_id": item.rule_id,
                        "category": item.category,
                        "turn_index": item.turn_index,
                        "speaker": item.speaker.value,
                        "base_weight": round(item.base_weight, 2),
                        "speaker_multiplier": round(multiplier, 2),
                        "score_contribution": 0.0,
                        "duplicate_suppressed": True,
                        "critical_override": item.critical_override,
                    }
                )
                continue

            seen_entities.add(entity_key)
            raw_contribution = round(item.base_weight * multiplier, 2)
            cat_cap = float(self._config.category_caps.get(item.category, 100.0))
            current_cat_total = category_totals.get(item.category, 0.0)
            remaining_cap = max(0.0, round(cat_cap - current_cat_total, 2))
            effective_contribution = round(min(raw_contribution, remaining_cap), 2)

            category_totals[item.category] = round(current_cat_total + effective_contribution, 2)

            scored_findings.append(
                ScoredFinding(
                    finding=item,
                    score_contribution=effective_contribution,
                    duplicate_suppressed=False,
                )
            )
            contributions.append(
                {
                    "rule_id": item.rule_id,
                    "category": item.category,
                    "turn_index": item.turn_index,
                    "speaker": item.speaker.value,
                    "base_weight": round(item.base_weight, 2),
                    "speaker_multiplier": round(multiplier, 2),
                    "score_contribution": effective_contribution,
                    "duplicate_suppressed": False,
                    "critical_override": item.critical_override,
                }
            )

        pre_floor_score = round(min(100.0, sum(category_totals.values())), 2)
        critical_floor_applied = False
        floor_adjustment = 0.0
        final_score = pre_floor_score

        if has_critical_override and pre_floor_score < self._config.critical_min_score:
            critical_floor_applied = True
            final_score = round(self._config.critical_min_score, 2)
            floor_adjustment = round(final_score - pre_floor_score, 2)

        severity = self._classify_severity(final_score, has_critical_override)

        breakdown = {
            "raw_finding_count": len(findings),
            "persisted_finding_count": len(scored_findings),
            "deduplicated_span_count": deduplicated_span_count,
            "duplicate_entity_count": duplicate_entity_count,
            "category_subtotals": category_totals,
            "pre_floor_score": pre_floor_score,
            "critical_floor_applied": critical_floor_applied,
            "critical_min_score": round(self._config.critical_min_score, 2),
            "floor_adjustment": floor_adjustment,
            "final_score": final_score,
            "contributions": contributions,
        }

        return ScoringResult(
            risk_score=final_score,
            severity=severity,
            scored_findings=scored_findings,
            score_breakdown=breakdown,
        )
