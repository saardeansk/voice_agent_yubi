"""Active policy inspection endpoint exposing safe policy metadata and scoring parameters."""

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict

from app.rules.loader import ScoringConfig, SeverityThresholds
from app.services.audit_service import AuditService

router = APIRouter(tags=["Policies"])


class ActivePolicyRuleSummary(BaseModel):
    """Safe, non-secret summary of an active rule."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    category: str
    severity_impact: str
    critical_override: bool
    description: str


class PolicyRuleCounts(BaseModel):
    """Counts of enabled rules grouped by detector stage."""

    model_config = ConfigDict(extra="forbid")

    pii_rules: int
    policy_rules: int
    safety_rules: int
    total_enabled_rules: int


class ActivePolicyResponse(BaseModel):
    """Structured metadata describing the active safety and compliance policy."""

    model_config = ConfigDict(extra="forbid")

    version_tag: str
    config_hash: str
    is_active: bool
    severity_thresholds: SeverityThresholds
    scoring: ScoringConfig
    enabled_categories: list[str]
    rule_counts: PolicyRuleCounts
    rules: list[ActivePolicyRuleSummary]


@router.get(
    "/policies/active",
    response_model=ActivePolicyResponse,
    summary="Inspect active safety & compliance policy configuration",
    description=(
        "Returns the active policy version, SHA-256 configuration hash, severity thresholds, "
        "risk scoring parameters, enabled detection categories, and safe rule summaries."
    ),
)
async def get_active_policy(request: Request) -> ActivePolicyResponse:
    """Return active policy metadata without exposing raw regexes or secrets."""
    audit_service: AuditService = request.app.state.audit_service
    policy = audit_service.policy

    enabled_pii = [r for r in policy.pii_rules if r.enabled]
    enabled_pol = [r for r in policy.policy_rules if r.enabled]
    enabled_saf = [r for r in policy.safety_rules if r.enabled]

    categories: set[str] = set()
    summaries: list[ActivePolicyRuleSummary] = []

    if enabled_pii:
        categories.add("PII")
    for r in enabled_pii:
        summaries.append(
            ActivePolicyRuleSummary(
                rule_id=r.rule_id,
                category="PII",
                severity_impact=r.severity_impact,
                critical_override=len(r.critical_speakers) > 0,
                description=r.description,
            )
        )

    for r in enabled_pol:
        categories.add(r.category)
        summaries.append(
            ActivePolicyRuleSummary(
                rule_id=r.rule_id,
                category=r.category,
                severity_impact=r.severity_impact,
                critical_override=r.critical_override,
                description=r.description,
            )
        )

    for r in enabled_saf:
        categories.add(r.category)
        summaries.append(
            ActivePolicyRuleSummary(
                rule_id=r.rule_id,
                category=r.category,
                severity_impact=r.severity_impact,
                critical_override=r.critical_override,
                description=r.description,
            )
        )

    return ActivePolicyResponse(
        version_tag=policy.version_tag,
        config_hash=policy.config_hash(),
        is_active=True,
        severity_thresholds=policy.scoring.severity_thresholds,
        scoring=policy.scoring,
        enabled_categories=sorted(categories),
        rule_counts=PolicyRuleCounts(
            pii_rules=len(enabled_pii),
            policy_rules=len(enabled_pol),
            safety_rules=len(enabled_saf),
            total_enabled_rules=len(summaries),
        ),
        rules=summaries,
    )
