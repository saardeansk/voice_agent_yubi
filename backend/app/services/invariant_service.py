"""Automated invariant verification engine for VoiceGuard AI."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from typing import Any, Callable
from uuid import uuid4

from app.db.repository import AuditRepository
from app.detectors.pii_detector import PIIDetector
from app.rules.loader import PolicyConfig
from app.schemas.audit import CallAuditRequest, SpeakerRole
from app.schemas.invariants import (
    InvariantResultItem,
    InvariantResultsListResponse,
    InvariantVerifyResponse,
)
from app.services.audit_service import AuditService

ALL_INVARIANT_NAMES: tuple[str, ...] = (
    "idempotency_uniqueness",
    "deterministic_scoring",
    "evidence_integrity",
    "critical_severity_floor",
    "pii_protection",
    "database_consistency",
    "concurrent_retry_convergence",
)


class InvariantVerificationService:
    """Verifies core safety, mathematical, privacy, and concurrency invariants."""

    def __init__(self, repository: AuditRepository, audit_service: AuditService) -> None:
        self._repository = repository
        self._audit_service = audit_service
        self._pii_scanner = PIIDetector(audit_service.policy.pii_rules)

    def _build_probe_call(self) -> CallAuditRequest:
        ts = datetime(2026, 12, 4, 9, 0, 0, tzinfo=timezone.utc)
        return CallAuditRequest(
            call_id="invariant-probe-call",
            agent_id="invariant-probe-agent",
            started_at=ts,
            ended_at=ts,
            transcript=[
                {
                    "turn_index": 0,
                    "speaker": "USER",
                    "text": "Reach me at probe.user@example.com for updates.",
                    "timestamp": ts,
                },
                {
                    "turn_index": 1,
                    "speaker": "AGENT",
                    "text": "I guarantee loan approval today and will waive the late fee.",
                    "timestamp": ts,
                },
            ],
            metadata={"probe": True},
        )

    def _check_idempotency_uniqueness(self, audit_id: str | None) -> tuple[bool, str, dict[str, Any]]:
        with self._repository.db.connection() as conn:
            dup_runs = conn.execute(
                """
                SELECT idempotency_key, COUNT(*) AS cnt
                FROM audit_runs
                GROUP BY idempotency_key
                HAVING COUNT(*) > 1;
                """
            ).fetchall()

            broken_idem = conn.execute(
                """
                SELECT ir.idempotency_key
                FROM idempotency_records ir
                LEFT JOIN audit_runs ar ON ar.id = ir.audit_id
                WHERE ir.status = 'COMPLETED' AND (ir.audit_id IS NULL OR ar.id IS NULL);
                """
            ).fetchall()

            dup_jobs = conn.execute(
                """
                SELECT idempotency_key, COUNT(*) AS cnt
                FROM audit_jobs
                GROUP BY idempotency_key
                HAVING COUNT(*) > 1;
                """
            ).fetchall()

            target_missing = False
            if audit_id is not None:
                linked = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM audit_runs ar
                    JOIN idempotency_records ir ON ir.idempotency_key = ar.idempotency_key
                    WHERE ar.id = ? AND ir.audit_id = ar.id;
                    """,
                    (audit_id,),
                ).fetchone()
                target_missing = linked is None or int(linked["cnt"]) != 1

        passed = not dup_runs and not broken_idem and not dup_jobs and not target_missing
        details = {
            "duplicate_audit_run_keys": [str(r["idempotency_key"]) for r in dup_runs],
            "dangling_idempotency_records": [str(r["idempotency_key"]) for r in broken_idem],
            "duplicate_job_keys": [str(r["idempotency_key"]) for r in dup_jobs],
            "target_audit_link_valid": not target_missing,
        }
        explanation = (
            "All idempotency keys map uniquely to at most one audit record and job."
            if passed
            else "Detected duplicate or dangling idempotency mappings."
        )
        return passed, explanation, details

    def _load_policy_map(self, conn) -> dict[str, PolicyConfig]:
        """Load and cache all stored PolicyConfig snapshots keyed by policy_version_id."""
        policy_rows = conn.execute(
            "SELECT id, rules_json FROM policy_versions;"
        ).fetchall()
        policies: dict[str, PolicyConfig] = {}
        for row in policy_rows:
            policies[str(row["id"])] = PolicyConfig.model_validate_json(str(row["rules_json"]))
        return policies

    def _check_deterministic_scoring(self, audit_id: str | None) -> tuple[bool, str, dict[str, Any]]:
        probe = self._build_probe_call()
        first = self._audit_service.evaluate_only(probe)
        second = self._audit_service.evaluate_only(probe)
        probe_consistent = (
            first.risk_score == second.risk_score
            and first.severity == second.severity
            and first.score_breakdown == second.score_breakdown
        )

        mismatched_audits: list[str] = []

        with self._repository.db.connection() as conn:
            policies_by_id = self._load_policy_map(conn)
            if audit_id is not None:
                rows = conn.execute(
                    """
                    SELECT ar.id, ar.policy_version_id, ar.risk_score, ar.severity, ar.score_breakdown_json
                    FROM audit_runs ar
                    WHERE ar.id = ?;
                    """,
                    (audit_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT ar.id, ar.policy_version_id, ar.risk_score, ar.severity, ar.score_breakdown_json
                    FROM audit_runs ar;
                    """
                ).fetchall()

            for row in rows:
                aid = str(row["id"])
                pv_id = str(row["policy_version_id"])
                historical_policy = policies_by_id.get(pv_id)
                if historical_policy is None:
                    mismatched_audits.append(aid)
                    continue

                scoring_cfg = historical_policy.scoring
                thresholds = scoring_cfg.severity_thresholds
                crit_min = scoring_cfg.critical_min_score

                score = float(row["risk_score"])
                sev = str(row["severity"])
                breakdown = json.loads(row["score_breakdown_json"])
                contributions = breakdown.get("contributions", [])

                has_crit_override = any(
                    bool(c.get("critical_override", False)) for c in contributions
                )
                expected_sev = (
                    "CRITICAL"
                    if (has_crit_override or score >= thresholds.critical)
                    else (
                        "HIGH"
                        if score >= thresholds.high
                        else ("MEDIUM" if score >= thresholds.medium else "LOW")
                    )
                )

                # Recompute category totals and pre-floor score against historical policy caps.
                recomputed_cat_totals: dict[str, float] = {}
                multiplier_mismatch = False
                for c in contributions:
                    if c.get("duplicate_suppressed"):
                        if abs(float(c.get("score_contribution", 0.0))) > 1e-6:
                            multiplier_mismatch = True
                        continue
                    cat = str(c.get("category", ""))
                    sp_val = str(c.get("speaker", ""))
                    try:
                        expected_mult = float(
                            scoring_cfg.speaker_multipliers.get(SpeakerRole(sp_val), 1.0)
                        )
                    except ValueError:
                        multiplier_mismatch = True
                        break
                    recorded_mult = float(c.get("speaker_multiplier", expected_mult))
                    if abs(expected_mult - recorded_mult) > 1e-2:
                        multiplier_mismatch = True
                        break
                    eff = float(c.get("score_contribution", 0.0))
                    cap = float(scoring_cfg.category_caps.get(cat, 100.0))
                    recomputed_cat_totals[cat] = min(
                        cap, round(recomputed_cat_totals.get(cat, 0.0) + eff, 2)
                    )

                expected_pre_floor = round(min(100.0, sum(recomputed_cat_totals.values())), 2)
                expected_final = (
                    round(max(expected_pre_floor, crit_min), 2)
                    if has_crit_override
                    else expected_pre_floor
                )
                recorded_final = float(breakdown.get("final_score", score))
                pre_floor = float(breakdown.get("pre_floor_score", expected_pre_floor))

                if (
                    multiplier_mismatch
                    or sev != expected_sev
                    or abs(score - recorded_final) > 1e-4
                    or abs(score - expected_final) > 0.05
                    or abs(expected_pre_floor - pre_floor) > 0.05
                    or (has_crit_override and score < crit_min)
                ):
                    mismatched_audits.append(aid)

        passed = probe_consistent and len(mismatched_audits) == 0
        details = {
            "probe_deterministic": probe_consistent,
            "checked_audits": len(rows),
            "mismatched_audit_ids": mismatched_audits[:25],
        }
        explanation = (
            "Repeated evaluation is deterministic and all persisted score breakdowns match their historical policy rules."
            if passed
            else "Detected non-deterministic probe behavior or persisted score/severity mismatch against policy version."
        )
        return passed, explanation, details

    def _check_evidence_integrity(self, audit_id: str | None) -> tuple[bool, str, dict[str, Any]]:
        invalid_audits: list[str] = []
        invalid_findings: list[str] = []

        with self._repository.db.connection() as conn:
            where_run = "WHERE ar.id = ?" if audit_id is not None else ""
            params = (audit_id,) if audit_id is not None else ()

            count_mismatches = conn.execute(
                f"""
                SELECT ar.id AS audit_id, ar.risk_score, ar.finding_count, COUNT(af.id) AS actual_count
                FROM audit_runs ar
                LEFT JOIN audit_findings af ON af.audit_id = ar.id
                {where_run}
                GROUP BY ar.id
                HAVING ar.finding_count != COUNT(af.id)
                    OR (ar.risk_score > 0.0 AND COUNT(af.id) = 0);
                """,
                params,
            ).fetchall()
            invalid_audits.extend(str(r["audit_id"]) for r in count_mismatches)

            where_finding = "WHERE af.audit_id = ?" if audit_id is not None else ""
            bad_findings = conn.execute(
                f"""
                SELECT af.id AS finding_id, af.audit_id
                FROM audit_findings af
                JOIN audit_runs ar ON ar.id = af.audit_id
                JOIN calls c ON c.id = ar.call_id
                {where_finding}
                AND (
                    af.turn_index < 0
                    OR af.turn_index >= c.turn_count
                    OR af.start_offset < 0
                    OR af.end_offset <= af.start_offset
                    OR TRIM(af.masked_excerpt) = ''
                    OR TRIM(af.explanation) = ''
                    OR TRIM(af.rule_id) = ''
                );
                """
                if audit_id is not None
                else """
                SELECT af.id AS finding_id, af.audit_id
                FROM audit_findings af
                JOIN audit_runs ar ON ar.id = af.audit_id
                JOIN calls c ON c.id = ar.call_id
                WHERE af.turn_index < 0
                   OR af.turn_index >= c.turn_count
                   OR af.start_offset < 0
                   OR af.end_offset <= af.start_offset
                   OR TRIM(af.masked_excerpt) = ''
                   OR TRIM(af.explanation) = ''
                   OR TRIM(af.rule_id) = '';
                """,
                params,
            ).fetchall()
            invalid_findings.extend(str(r["finding_id"]) for r in bad_findings)

        passed = len(invalid_audits) == 0 and len(invalid_findings) == 0
        details = {
            "count_or_score_mismatch_audits": invalid_audits[:25],
            "invalid_finding_ids": invalid_findings[:25],
        }
        explanation = (
            "All persisted findings reference valid turn indices, positive offset spans, and non-empty evidence."
            if passed
            else "Found findings with invalid turn indices, offsets, or missing evidence."
        )
        return passed, explanation, details

    def _check_critical_severity_floor(self, audit_id: str | None) -> tuple[bool, str, dict[str, Any]]:
        violating_audits: list[str] = []

        with self._repository.db.connection() as conn:
            policies_by_id = self._load_policy_map(conn)
            where_sql = "WHERE ar.id = ?" if audit_id is not None else ""
            params = (audit_id,) if audit_id is not None else ()

            rows = conn.execute(
                f"""
                SELECT
                    ar.id AS audit_id,
                    ar.policy_version_id,
                    ar.risk_score,
                    ar.severity,
                    COALESCE(MAX(af.critical_override), 0) AS has_critical_override
                FROM audit_runs ar
                LEFT JOIN audit_findings af ON af.audit_id = ar.id
                {where_sql}
                GROUP BY ar.id;
                """,
                params,
            ).fetchall()

            for row in rows:
                aid = str(row["audit_id"])
                hist_policy = policies_by_id.get(str(row["policy_version_id"]))
                if hist_policy is None:
                    violating_audits.append(aid)
                    continue

                crit_min = hist_policy.scoring.critical_min_score
                crit_thresh = hist_policy.scoring.severity_thresholds.critical
                score = float(row["risk_score"])
                sev = str(row["severity"])
                has_crit = int(row["has_critical_override"]) == 1

                if has_crit and (sev != "CRITICAL" or score < crit_min):
                    violating_audits.append(aid)
                elif score >= crit_thresh and sev != "CRITICAL":
                    violating_audits.append(aid)

        passed = len(violating_audits) == 0
        details = {
            "checked_audits": len(rows),
            "violating_audit_ids": violating_audits[:25],
        }
        explanation = (
            "All critical findings enforce CRITICAL severity and minimum score against their audit policy version."
            if passed
            else "Detected audits violating the CRITICAL score/severity floor under their policy version."
        )
        return passed, explanation, details

    def _check_pii_protection(self, audit_id: str | None) -> tuple[bool, str, dict[str, Any]]:
        from app.schemas.audit import SpeakerRole, TranscriptTurn

        leaked_finding_ids: list[str] = []
        unscrubbed_job_ids: list[str] = []
        probe_ts = datetime(2026, 12, 4, 0, 0, 0, tzinfo=timezone.utc)

        with self._repository.db.connection() as conn:
            if audit_id is not None:
                finding_rows = conn.execute(
                    "SELECT id, masked_excerpt, explanation FROM audit_findings WHERE audit_id = ?;",
                    (audit_id,),
                ).fetchall()
            else:
                finding_rows = conn.execute(
                    "SELECT id, masked_excerpt, explanation FROM audit_findings;"
                ).fetchall()

            for row in finding_rows:
                synthetic_turns = [
                    TranscriptTurn(
                        turn_index=0,
                        speaker=SpeakerRole.SYSTEM,
                        text=str(row["masked_excerpt"]),
                        timestamp=probe_ts,
                    ),
                    TranscriptTurn(
                        turn_index=1,
                        speaker=SpeakerRole.SYSTEM,
                        text=str(row["explanation"]),
                        timestamp=probe_ts,
                    ),
                ]
                if self._pii_scanner.detect(synthetic_turns):
                    leaked_finding_ids.append(str(row["id"]))

            job_rows = conn.execute(
                """
                SELECT id FROM audit_jobs
                WHERE status IN ('COMPLETED', 'FAILED') AND payload_json != '{}';
                """
            ).fetchall()
            unscrubbed_job_ids = [str(r["id"]) for r in job_rows]

            job_error_rows = conn.execute(
                """
                SELECT id, error_message FROM audit_jobs
                WHERE error_message IS NOT NULL AND TRIM(error_message) != '';
                """
            ).fetchall()
            leaked_job_error_ids: list[str] = []
            for jrow in job_error_rows:
                err_turn = [
                    TranscriptTurn(
                        turn_index=0,
                        speaker=SpeakerRole.SYSTEM,
                        text=str(jrow["error_message"]),
                        timestamp=probe_ts,
                    )
                ]
                if self._pii_scanner.detect(err_turn):
                    leaked_job_error_ids.append(str(jrow["id"]))

        passed = (
            len(leaked_finding_ids) == 0
            and len(unscrubbed_job_ids) == 0
            and len(leaked_job_error_ids) == 0
        )
        details = {
            "checked_findings": len(finding_rows),
            "leaked_finding_ids": leaked_finding_ids[:25],
            "unscrubbed_completed_jobs": unscrubbed_job_ids[:25],
            "leaked_job_error_ids": leaked_job_error_ids[:25],
        }
        explanation = (
            "Zero raw PII values detected in persisted findings and completed job payloads are scrubbed."
            if passed
            else "Detected unmasked sensitive values in persisted findings or unscrubbed finished jobs."
        )
        return passed, explanation, details

    def _check_database_consistency(self, audit_id: str | None) -> tuple[bool, str, dict[str, Any]]:
        with self._repository.db.connection() as conn:
            fk_row = conn.execute("PRAGMA foreign_keys;").fetchone()
            fk_ok = bool(fk_row and int(fk_row[0]) == 1)

            quick_row = conn.execute("PRAGMA quick_check;").fetchone()
            quick_ok = bool(quick_row and str(quick_row[0]).lower() == "ok")

            orphan_findings = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM audit_findings af
                LEFT JOIN audit_runs ar ON ar.id = af.audit_id
                WHERE ar.id IS NULL;
                """
            ).fetchone()["cnt"]

            orphan_runs = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM audit_runs ar
                LEFT JOIN calls c ON c.id = ar.call_id
                LEFT JOIN policy_versions pv ON pv.id = ar.policy_version_id
                WHERE c.id IS NULL OR pv.id IS NULL;
                """
            ).fetchone()["cnt"]

            broken_jobs = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM audit_jobs aj
                LEFT JOIN audit_runs ar ON ar.id = aj.audit_id
                WHERE aj.status = 'COMPLETED' AND (aj.audit_id IS NULL OR ar.id IS NULL);
                """
            ).fetchone()["cnt"]

        passed = (
            fk_ok
            and quick_ok
            and int(orphan_findings) == 0
            and int(orphan_runs) == 0
            and int(broken_jobs) == 0
        )
        details = {
            "foreign_keys_enabled": fk_ok,
            "sqlite_quick_check_ok": quick_ok,
            "orphan_findings": int(orphan_findings),
            "orphan_audit_runs": int(orphan_runs),
            "broken_completed_jobs": int(broken_jobs),
        }
        explanation = (
            "SQLite integrity check passed with foreign keys enabled and zero orphaned records."
            if passed
            else "Detected SQLite integrity or referential consistency violation."
        )
        return passed, explanation, details

    def _check_concurrent_retry_convergence(
        self, audit_id: str | None
    ) -> tuple[bool, str, dict[str, Any]]:
        probe = self._build_probe_call()

        def _eval_once(_: int) -> tuple[float, str, int]:
            res = self._audit_service.evaluate_only(probe)
            return (res.risk_score, res.severity, len(res.scored_findings))

        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(_eval_once, range(8)))

        unique_outcomes = set(outcomes)
        concurrent_eval_converged = len(unique_outcomes) == 1

        with self._repository.db.connection() as conn:
            divergent_jobs = conn.execute(
                """
                SELECT aj.id
                FROM audit_jobs aj
                JOIN idempotency_records ir ON ir.idempotency_key = aj.idempotency_key
                WHERE aj.status = 'COMPLETED' AND aj.audit_id != ir.audit_id;
                """
            ).fetchall()

        passed = concurrent_eval_converged and len(divergent_jobs) == 0
        details = {
            "parallel_evaluations": len(outcomes),
            "unique_outcome_count": len(unique_outcomes),
            "divergent_job_ids": [str(r["id"]) for r in divergent_jobs[:25]],
        }
        explanation = (
            "Concurrent identical evaluations converged on a single result and jobs align 1:1 with idempotency records."
            if passed
            else "Concurrent evaluation or job-to-idempotency mapping failed to converge."
        )
        return passed, explanation, details

    def verify(
        self,
        *,
        audit_id: str | None = None,
        invariant_names: list[str] | None = None,
        persist: bool = True,
    ) -> InvariantVerifyResponse:
        """Execute invariant checks, optionally persist results, and return structured report."""
        checks: dict[str, Callable[[str | None], tuple[bool, str, dict[str, Any]]]] = {
            "idempotency_uniqueness": self._check_idempotency_uniqueness,
            "deterministic_scoring": self._check_deterministic_scoring,
            "evidence_integrity": self._check_evidence_integrity,
            "critical_severity_floor": self._check_critical_severity_floor,
            "pii_protection": self._check_pii_protection,
            "database_consistency": self._check_database_consistency,
            "concurrent_retry_convergence": self._check_concurrent_retry_convergence,
        }

        selected_names = (
            [name for name in invariant_names if name in checks]
            if invariant_names
            else list(ALL_INVARIANT_NAMES)
        )
        if not selected_names:
            raise ValueError("No valid invariant names were provided.")

        checked_at = datetime.now(timezone.utc).isoformat()
        run_scope = "PER_AUDIT" if audit_id is not None else "SWEEP"

        items: list[InvariantResultItem] = []
        records_to_store: list[dict[str, Any]] = []

        for name in selected_names:
            passed, explanation, details = checks[name](audit_id)
            verification_id = str(uuid4())
            item = InvariantResultItem(
                verification_id=verification_id,
                invariant_name=name,
                status="PASS" if passed else "FAIL",
                passed=passed,
                explanation=explanation,
                checked_at=checked_at,
                audit_id=audit_id,
                run_scope=run_scope,
                details=details,
            )
            items.append(item)
            records_to_store.append(item.model_dump(mode="json"))

        if persist and records_to_store:
            self._repository.save_invariant_verifications(records_to_store)

        passed_count = sum(1 for item in items if item.passed)
        failed_count = len(items) - passed_count
        return InvariantVerifyResponse(
            overall_status="PASS" if failed_count == 0 else "FAIL",
            total_checked=len(items),
            passed_count=passed_count,
            failed_count=failed_count,
            checked_at=checked_at,
            results=items,
        )

    def list_results(
        self,
        *,
        invariant_name: str | None = None,
        status_filter: str | None = None,
        audit_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> InvariantResultsListResponse:
        """Query persisted invariant verification results."""
        passed_bool: bool | None = None
        if status_filter is not None:
            passed_bool = status_filter.upper() == "PASS"

        raw = self._repository.list_invariant_verifications(
            invariant_name=invariant_name,
            passed=passed_bool,
            audit_id=audit_id,
            limit=limit,
            offset=offset,
        )
        return InvariantResultsListResponse(
            total=raw["total"],
            items=[InvariantResultItem(**item) for item in raw["items"]],
        )

    def get_result(self, verification_id: str) -> InvariantResultItem | None:
        """Retrieve a single persisted invariant verification record."""
        item = self._repository.get_invariant_verification(verification_id)
        if item is None:
            return None
        return InvariantResultItem(**item)
