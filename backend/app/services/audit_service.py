"""Audit orchestration service coordinating detectors, scoring, and SQLite persistence."""

from datetime import datetime, timezone
import hashlib
import json
import logging
import sqlite3
import time

from app.db.repository import AuditRepository, IdempotencyConflictError
from app.detectors.pii_detector import PIIDetector
from app.detectors.policy_detector import PolicyDetector
from app.detectors.safety_detector import SafetyDetector
from app.rules.loader import PolicyConfig, get_default_policy
from app.schemas.audit import AuditResponse, CallAuditRequest
from app.services.risk_scoring import RiskScorer

logger = logging.getLogger("voiceguard.audit")


class AuditService:
    """Coordinates deterministic safety evaluation and idempotent audit persistence."""

    def __init__(
        self,
        repository: AuditRepository,
        policy: PolicyConfig | None = None,
    ) -> None:
        self._repository = repository
        self._policy = policy or get_default_policy()
        self._policy_hash = self._policy.config_hash()

        self._pii_detector = PIIDetector(self._policy.pii_rules)
        self._policy_detector = PolicyDetector(self._policy.policy_rules)
        self._safety_detector = SafetyDetector(self._policy.safety_rules)
        self._scorer = RiskScorer(self._policy.scoring)

    @property
    def policy(self) -> PolicyConfig:
        """Return active PolicyConfig."""
        return self._policy

    def compute_request_hash(self, call_request: CallAuditRequest) -> str:
        """Compute canonical SHA-256 digest of call payload and active policy configuration."""
        canonical_payload = json.dumps(
            {
                "request": call_request.model_dump(mode="json"),
                "policy_version": self._policy.version_tag,
                "policy_hash": self._policy_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

    def resolve_idempotency_key(
        self,
        call_request: CallAuditRequest,
        request_hash: str,
        explicit_key: str | None,
    ) -> str:
        """Resolve client-supplied or deterministic auto-derived idempotency key."""
        if explicit_key is not None and explicit_key.strip():
            return f"client:{explicit_key.strip()}"
        return f"auto:{call_request.call_id}:{self._policy.version_tag}:{request_hash[:32]}"

    def _compute_request_hash(self, call_request: CallAuditRequest) -> str:
        return self.compute_request_hash(call_request)

    def _resolve_idempotency_key(
        self,
        call_request: CallAuditRequest,
        request_hash: str,
        explicit_key: str | None,
    ) -> str:
        return self.resolve_idempotency_key(call_request, request_hash, explicit_key)

    def list_audits(
        self,
        severity: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict:
        """List persisted audit summaries ordered newest-first."""
        return self._repository.list_audits(severity=severity, limit=limit, offset=offset)

    def evaluate_only(self, call_request: CallAuditRequest):
        """Run all detectors and risk scoring purely in memory without persistence."""
        turns = call_request.transcript
        pii_findings = self._pii_detector.detect(turns)
        policy_findings = self._policy_detector.detect(
            turns, redact_excerpt=self._pii_detector.build_safe_excerpt
        )
        safety_findings = self._safety_detector.detect(
            turns, redact_excerpt=self._pii_detector.build_safe_excerpt
        )
        all_findings = pii_findings + policy_findings + safety_findings
        return self._scorer.score(all_findings)

    def audit_call(
        self,
        call_request: CallAuditRequest,
        idempotency_key: str | None = None,
    ) -> AuditResponse:
        """Audit a voice-agent call transcript with idempotency and SQLite persistence."""
        start = time.perf_counter()
        request_hash = self._compute_request_hash(call_request)
        resolved_key = self._resolve_idempotency_key(call_request, request_hash, idempotency_key)

        existing = self._repository.get_by_idempotency_key(resolved_key)
        if existing is not None:
            if existing["request_hash"] != request_hash:
                raise IdempotencyConflictError(
                    "Idempotency-Key was previously used with a different call payload or policy version."
                )
            if existing["audit"] is not None:
                logger.info(
                    "Idempotent audit replay served",
                    extra={
                        "call_id": call_request.call_id,
                        "audit_id": existing["audit"]["audit_id"],
                        "policy_version": self._policy.version_tag,
                    },
                )
                return AuditResponse(**existing["audit"], idempotent_replay=True)

        scoring_result = self.evaluate_only(call_request)
        processing_ms = round((time.perf_counter() - start) * 1000.0, 2)
        now_iso = datetime.now(timezone.utc).isoformat()

        try:
            persisted = self._repository.save_audit_result(
                call_request=call_request,
                policy=self._policy,
                idempotency_key=resolved_key,
                request_hash=request_hash,
                scoring_result=scoring_result,
                processing_ms=processing_ms,
                timestamp_iso=now_iso,
            )
        except sqlite3.IntegrityError:
            # Handle concurrent duplicate submission losing the uniqueness race.
            raced = self._repository.get_by_idempotency_key(resolved_key)
            if raced is not None and raced["audit"] is not None:
                if raced["request_hash"] != request_hash:
                    raise IdempotencyConflictError(
                        "Idempotency-Key was concurrently used with a different call payload."
                    )
                return AuditResponse(**raced["audit"], idempotent_replay=True)
            raise

        logger.info(
            "Call audit completed",
            extra={
                "call_id": call_request.call_id,
                "audit_id": persisted["audit_id"],
                "severity": persisted["severity"],
                "risk_score": persisted["risk_score"],
                "finding_count": persisted["finding_count"],
                "policy_version": persisted["policy_version"],
                "processing_ms": persisted["processing_ms"],
            },
        )
        return AuditResponse(**persisted, idempotent_replay=False)

    def get_audit(self, audit_id: str) -> AuditResponse | None:
        """Retrieve a previously persisted audit result by ID."""
        record = self._repository.get_audit_by_id(audit_id)
        if record is None:
            return None
        return AuditResponse(**record, idempotent_replay=False)
