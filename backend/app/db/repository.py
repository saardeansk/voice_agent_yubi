"""Parameterized SQLite repository for audits, jobs, invariants, and analytics."""

import json
import sqlite3
from typing import Any
from uuid import uuid4

from app.rules.loader import PolicyConfig
from app.schemas.audit import CallAuditRequest
from app.services.risk_scoring import ScoringResult


class PolicyConflictError(RuntimeError):
    """Raised when a policy version tag collides with a different configuration hash."""


class IdempotencyConflictError(Exception):
    """Raised when an Idempotency-Key is reused with a different request payload."""


class AuditRepository:
    """Encapsulates all SQLite queries and atomic persistence for VoiceGuard AI."""

    def __init__(self, db_manager) -> None:
        self._db = db_manager

    @property
    def db(self):
        """Expose underlying DatabaseManager for read-only integrity checks."""
        return self._db

    def ensure_policy_version(self, conn: sqlite3.Connection, policy: PolicyConfig, created_at: str) -> str:
        """Return policy_version_id for ``policy``, inserting or activating it safely."""
        config_hash = policy.config_hash()
        row = conn.execute(
            "SELECT id, config_hash, is_active FROM policy_versions WHERE version_tag = ?;",
            (policy.version_tag,),
        ).fetchone()
        if row is not None:
            if row["config_hash"] != config_hash:
                raise PolicyConflictError(
                    f"Policy version '{policy.version_tag}' already exists with a different config hash."
                )
            if int(row["is_active"]) != 1:
                conn.execute("UPDATE policy_versions SET is_active = 0 WHERE is_active = 1;")
                conn.execute(
                    "UPDATE policy_versions SET is_active = 1 WHERE id = ?;",
                    (str(row["id"]),),
                )
            return str(row["id"])

        policy_id = str(uuid4())
        conn.execute("UPDATE policy_versions SET is_active = 0 WHERE is_active = 1;")
        conn.execute(
            """
            INSERT INTO policy_versions (id, version_tag, config_hash, rules_json, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?);
            """,
            (
                policy_id,
                policy.version_tag,
                config_hash,
                json.dumps(policy.model_dump(mode="json"), sort_keys=True),
                created_at,
            ),
        )
        return policy_id

    def get_by_idempotency_key(self, idempotency_key: str) -> dict[str, Any] | None:
        """Fetch an idempotency record and its associated audit run, if present."""
        with self._db.connection() as conn:
            idem = conn.execute(
                """
                SELECT idempotency_key, request_hash, audit_id, status
                FROM idempotency_records
                WHERE idempotency_key = ?;
                """,
                (idempotency_key,),
            ).fetchone()
            if idem is None:
                return None

            audit_data = None
            if idem["audit_id"] is not None:
                audit_data = self._fetch_audit_with_findings(conn, str(idem["audit_id"]))

            return {
                "idempotency_key": str(idem["idempotency_key"]),
                "request_hash": str(idem["request_hash"]),
                "status": str(idem["status"]),
                "audit": audit_data,
            }

    def get_audit_by_id(self, audit_id: str) -> dict[str, Any] | None:
        """Fetch a persisted audit run with its findings by audit_id."""
        with self._db.connection() as conn:
            return self._fetch_audit_with_findings(conn, audit_id)

    def list_audits(
        self,
        severity: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List persisted audits ordered newest-first with optional severity filtering."""
        with self._db.connection() as conn:
            where_clause = ""
            params: list[Any] = []
            if severity is not None:
                where_clause = "WHERE ar.severity = ?"
                params.append(severity)

            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM audit_runs ar {where_clause};",
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT
                    ar.id AS audit_id,
                    c.external_call_id AS call_id,
                    c.agent_id AS agent_id,
                    ar.severity AS severity,
                    ar.risk_score AS risk_score,
                    ar.finding_count AS finding_count,
                    ar.processing_ms AS processing_ms,
                    ar.created_at AS created_at
                FROM audit_runs ar
                JOIN calls c ON c.id = ar.call_id
                {where_clause}
                ORDER BY ar.created_at DESC, ar.id DESC
                LIMIT ? OFFSET ?;
                """,
                tuple(params + [limit, offset]),
            ).fetchall()

        return {
            "total": int(total_row["cnt"]) if total_row else 0,
            "items": [
                {
                    "audit_id": str(r["audit_id"]),
                    "call_id": str(r["call_id"]),
                    "agent_id": str(r["agent_id"]),
                    "severity": str(r["severity"]),
                    "risk_score": float(r["risk_score"]),
                    "finding_count": int(r["finding_count"]),
                    "processing_ms": float(r["processing_ms"]),
                    "created_at": str(r["created_at"]),
                }
                for r in rows
            ],
        }

    def _fetch_audit_with_findings(
        self, conn: sqlite3.Connection, audit_id: str
    ) -> dict[str, Any] | None:
        run_row = conn.execute(
            """
            SELECT
                ar.id AS audit_id,
                c.external_call_id AS call_id,
                c.agent_id AS agent_id,
                pv.version_tag AS policy_version,
                ar.status AS status,
                ar.risk_score AS risk_score,
                ar.severity AS severity,
                ar.score_breakdown_json AS score_breakdown_json,
                ar.finding_count AS finding_count,
                ar.processing_ms AS processing_ms,
                ar.created_at AS created_at,
                ar.completed_at AS completed_at
            FROM audit_runs ar
            JOIN calls c ON c.id = ar.call_id
            JOIN policy_versions pv ON pv.id = ar.policy_version_id
            WHERE ar.id = ?;
            """,
            (audit_id,),
        ).fetchone()
        if run_row is None:
            return None

        finding_rows = conn.execute(
            """
            SELECT
                id AS finding_id,
                rule_id,
                category,
                severity_impact,
                critical_override,
                score_contribution,
                turn_index,
                speaker,
                start_offset,
                end_offset,
                masked_excerpt,
                explanation
            FROM audit_findings
            WHERE audit_id = ?
            ORDER BY turn_index ASC, start_offset ASC, end_offset ASC, rule_id ASC;
            """,
            (audit_id,),
        ).fetchall()

        findings = [
            {
                "finding_id": str(row["finding_id"]),
                "rule_id": str(row["rule_id"]),
                "category": str(row["category"]),
                "severity_impact": str(row["severity_impact"]),
                "critical_override": bool(row["critical_override"]),
                "score_contribution": float(row["score_contribution"]),
                "turn_index": int(row["turn_index"]),
                "speaker": str(row["speaker"]),
                "start_offset": int(row["start_offset"]),
                "end_offset": int(row["end_offset"]),
                "masked_excerpt": str(row["masked_excerpt"]),
                "explanation": str(row["explanation"]),
            }
            for row in finding_rows
        ]

        return {
            "audit_id": str(run_row["audit_id"]),
            "call_id": str(run_row["call_id"]),
            "agent_id": str(run_row["agent_id"]),
            "policy_version": str(run_row["policy_version"]),
            "status": str(run_row["status"]),
            "risk_score": float(run_row["risk_score"]),
            "severity": str(run_row["severity"]),
            "finding_count": int(run_row["finding_count"]),
            "findings": findings,
            "score_breakdown": json.loads(run_row["score_breakdown_json"]),
            "processing_ms": float(run_row["processing_ms"]),
            "created_at": str(run_row["created_at"]),
            "completed_at": str(run_row["completed_at"]) if run_row["completed_at"] else None,
        }

    def _insert_audit_records(
        self,
        conn: sqlite3.Connection,
        *,
        call_request: CallAuditRequest,
        policy: PolicyConfig,
        idempotency_key: str,
        request_hash: str,
        scoring_result: ScoringResult,
        processing_ms: float,
        timestamp_iso: str,
    ) -> str:
        """Insert call, audit_run, audit_findings, and idempotency_records within an active tx."""
        call_pk = str(uuid4())
        audit_id = str(uuid4())
        policy_version_id = self.ensure_policy_version(conn, policy, timestamp_iso)

        conn.execute(
            """
            INSERT INTO calls (
                id, external_call_id, agent_id, started_at, ended_at,
                turn_count, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                call_pk,
                call_request.call_id,
                call_request.agent_id,
                call_request.started_at.isoformat(),
                call_request.ended_at.isoformat(),
                len(call_request.transcript),
                json.dumps(call_request.metadata, sort_keys=True),
                timestamp_iso,
            ),
        )

        conn.execute(
            """
            INSERT INTO audit_runs (
                id, call_id, policy_version_id, idempotency_key, status,
                risk_score, severity, score_breakdown_json, finding_count,
                processing_ms, created_at, completed_at
            ) VALUES (?, ?, ?, ?, 'COMPLETED', ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                audit_id,
                call_pk,
                policy_version_id,
                idempotency_key,
                scoring_result.risk_score,
                scoring_result.severity,
                json.dumps(scoring_result.score_breakdown, sort_keys=True),
                len(scoring_result.scored_findings),
                round(processing_ms, 2),
                timestamp_iso,
                timestamp_iso,
            ),
        )

        for item in scoring_result.scored_findings:
            f = item.finding
            conn.execute(
                """
                INSERT INTO audit_findings (
                    id, audit_id, rule_id, category, severity_impact,
                    critical_override, score_contribution, turn_index, speaker,
                    start_offset, end_offset, masked_excerpt, explanation, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    str(uuid4()),
                    audit_id,
                    f.rule_id,
                    f.category,
                    f.severity_impact,
                    1 if f.critical_override else 0,
                    item.score_contribution,
                    f.turn_index,
                    f.speaker.value,
                    f.start_offset,
                    f.end_offset,
                    f.masked_excerpt,
                    f.explanation,
                    timestamp_iso,
                ),
            )

        conn.execute(
            """
            INSERT INTO idempotency_records (
                idempotency_key, request_hash, audit_id, status, created_at, updated_at
            ) VALUES (?, ?, ?, 'COMPLETED', ?, ?);
            """,
            (idempotency_key, request_hash, audit_id, timestamp_iso, timestamp_iso),
        )
        return audit_id

    def save_audit_result(
        self,
        *,
        call_request: CallAuditRequest,
        policy: PolicyConfig,
        idempotency_key: str,
        request_hash: str,
        scoring_result: ScoringResult,
        processing_ms: float,
        timestamp_iso: str,
    ) -> dict[str, Any]:
        """Atomically persist call metadata, audit run, findings, and idempotency record."""
        with self._db.transaction() as conn:
            audit_id = self._insert_audit_records(
                conn,
                call_request=call_request,
                policy=policy,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                scoring_result=scoring_result,
                processing_ms=processing_ms,
                timestamp_iso=timestamp_iso,
            )
            persisted = self._fetch_audit_with_findings(conn, audit_id)
            assert persisted is not None
            return persisted

    # ------------------------------------------------------------------
    # Persistent SQLite Job Queue Operations
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_job_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "job_id": str(row["id"]),
            "call_id": str(row["call_id"]),
            "status": str(row["status"]),
            "attempt_count": int(row["attempt_count"]),
            "max_attempts": int(row["max_attempts"]),
            "audit_id": str(row["audit_id"]) if row["audit_id"] else None,
            "error_message": str(row["error_message"]) if row["error_message"] else None,
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "completed_at": str(row["completed_at"]) if row["completed_at"] else None,
        }

    def enqueue_audit_job(
        self,
        *,
        call_request: CallAuditRequest,
        idempotency_key: str,
        request_hash: str,
        max_attempts: int,
        now_iso: str,
    ) -> tuple[dict[str, Any], bool]:
        """Atomically enqueue an audit job or return an existing idempotent job."""
        with self._db.transaction() as conn:
            existing_job = conn.execute(
                """
                SELECT id, request_hash, call_id, status, attempt_count, max_attempts,
                       audit_id, error_message, created_at, updated_at, completed_at
                FROM audit_jobs
                WHERE idempotency_key = ?;
                """,
                (idempotency_key,),
            ).fetchone()
            if existing_job is not None:
                if str(existing_job["request_hash"]) != request_hash:
                    raise IdempotencyConflictError(
                        "Idempotency-Key was previously used with a different call payload or policy version."
                    )
                return self._row_to_job_dict(existing_job), True

            existing_idem = conn.execute(
                """
                SELECT request_hash, audit_id, status
                FROM idempotency_records
                WHERE idempotency_key = ?;
                """,
                (idempotency_key,),
            ).fetchone()
            if existing_idem is not None:
                if str(existing_idem["request_hash"]) != request_hash:
                    raise IdempotencyConflictError(
                        "Idempotency-Key was previously used with a different call payload or policy version."
                    )
                if existing_idem["status"] == "COMPLETED" and existing_idem["audit_id"] is not None:
                    job_id = str(uuid4())
                    conn.execute(
                        """
                        INSERT INTO audit_jobs (
                            id, idempotency_key, request_hash, call_id, payload_json,
                            status, attempt_count, max_attempts, audit_id,
                            available_at, created_at, updated_at, completed_at
                        ) VALUES (?, ?, ?, ?, '{}', 'COMPLETED', 0, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            job_id,
                            idempotency_key,
                            request_hash,
                            call_request.call_id,
                            max_attempts,
                            str(existing_idem["audit_id"]),
                            now_iso,
                            now_iso,
                            now_iso,
                            now_iso,
                        ),
                    )
                    created = conn.execute(
                        """
                        SELECT id, call_id, status, attempt_count, max_attempts,
                               audit_id, error_message, created_at, updated_at, completed_at
                        FROM audit_jobs WHERE id = ?;
                        """,
                        (job_id,),
                    ).fetchone()
                    assert created is not None
                    return self._row_to_job_dict(created), True

            job_id = str(uuid4())
            conn.execute(
                """
                INSERT INTO audit_jobs (
                    id, idempotency_key, request_hash, call_id, payload_json,
                    status, attempt_count, max_attempts, available_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'PENDING', 0, ?, ?, ?, ?);
                """,
                (
                    job_id,
                    idempotency_key,
                    request_hash,
                    call_request.call_id,
                    call_request.model_dump_json(),
                    max_attempts,
                    now_iso,
                    now_iso,
                    now_iso,
                ),
            )
            created = conn.execute(
                """
                SELECT id, call_id, status, attempt_count, max_attempts,
                       audit_id, error_message, created_at, updated_at, completed_at
                FROM audit_jobs WHERE id = ?;
                """,
                (job_id,),
            ).fetchone()
            assert created is not None
            return self._row_to_job_dict(created), False

    def get_job_by_id(self, job_id: str) -> dict[str, Any] | None:
        """Fetch job metadata and status without returning raw transcript payloads."""
        with self._db.connection() as conn:
            row = conn.execute(
                """
                SELECT id, call_id, status, attempt_count, max_attempts,
                       audit_id, error_message, created_at, updated_at, completed_at
                FROM audit_jobs
                WHERE id = ?;
                """,
                (job_id,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_job_dict(row)

    def recover_stale_jobs(self, now_iso: str, lease_cutoff_iso: str | None = None) -> int:
        """Reset crashed or lease-expired PROCESSING jobs back to PENDING or FAILED."""
        with self._db.transaction() as conn:
            if lease_cutoff_iso is None:
                res_retry = conn.execute(
                    """
                    UPDATE audit_jobs
                    SET status = 'PENDING', worker_id = NULL, available_at = ?, updated_at = ?
                    WHERE status = 'PROCESSING' AND attempt_count < max_attempts;
                    """,
                    (now_iso, now_iso),
                )
                res_fail = conn.execute(
                    """
                    UPDATE audit_jobs
                    SET status = 'FAILED', payload_json = '{}', worker_id = NULL,
                        error_message = COALESCE(error_message, 'Exceeded max attempts prior to restart.'),
                        updated_at = ?
                    WHERE status = 'PROCESSING' AND attempt_count >= max_attempts;
                    """,
                    (now_iso,),
                )
            else:
                res_retry = conn.execute(
                    """
                    UPDATE audit_jobs
                    SET status = 'PENDING', worker_id = NULL, available_at = ?, updated_at = ?
                    WHERE status = 'PROCESSING' AND claimed_at <= ? AND attempt_count < max_attempts;
                    """,
                    (now_iso, now_iso, lease_cutoff_iso),
                )
                res_fail = conn.execute(
                    """
                    UPDATE audit_jobs
                    SET status = 'FAILED', payload_json = '{}', worker_id = NULL,
                        error_message = COALESCE(error_message, 'Job lease expired after max attempts.'),
                        updated_at = ?
                    WHERE status = 'PROCESSING' AND claimed_at <= ? AND attempt_count >= max_attempts;
                    """,
                    (now_iso, lease_cutoff_iso),
                )
            return int(res_retry.rowcount + res_fail.rowcount)

    def claim_next_job(
        self, worker_id: str, now_iso: str, lease_cutoff_iso: str
    ) -> dict[str, Any] | None:
        """Atomically claim one eligible PENDING or lease-expired PROCESSING job."""
        with self._db.transaction() as conn:
            candidate = conn.execute(
                """
                SELECT id
                FROM audit_jobs
                WHERE (status = 'PENDING' AND available_at <= ?)
                   OR (status = 'PROCESSING' AND claimed_at <= ? AND attempt_count < max_attempts)
                ORDER BY created_at ASC, id ASC
                LIMIT 1;
                """,
                (now_iso, lease_cutoff_iso),
            ).fetchone()
            if candidate is None:
                return None

            job_id = str(candidate["id"])
            updated = conn.execute(
                """
                UPDATE audit_jobs
                SET status = 'PROCESSING',
                    worker_id = ?,
                    attempt_count = attempt_count + 1,
                    claimed_at = ?,
                    updated_at = ?
                WHERE id = ? AND status IN ('PENDING', 'PROCESSING');
                """,
                (worker_id, now_iso, now_iso, job_id),
            )
            if updated.rowcount != 1:
                return None

            claimed = conn.execute(
                """
                SELECT id, idempotency_key, request_hash, call_id, payload_json,
                       attempt_count, max_attempts
                FROM audit_jobs
                WHERE id = ?;
                """,
                (job_id,),
            ).fetchone()
            if claimed is None:
                return None
            return {
                "job_id": str(claimed["id"]),
                "idempotency_key": str(claimed["idempotency_key"]),
                "request_hash": str(claimed["request_hash"]),
                "call_id": str(claimed["call_id"]),
                "payload_json": str(claimed["payload_json"]),
                "attempt_count": int(claimed["attempt_count"]),
                "max_attempts": int(claimed["max_attempts"]),
            }

    def complete_job_with_audit(
        self,
        *,
        job_id: str,
        call_request: CallAuditRequest,
        policy: PolicyConfig,
        idempotency_key: str,
        request_hash: str,
        scoring_result: ScoringResult,
        processing_ms: float,
        now_iso: str,
    ) -> str:
        """Atomically persist audit results and mark job COMPLETED with payload scrubbed."""
        with self._db.transaction() as conn:
            existing_idem = conn.execute(
                "SELECT audit_id, status FROM idempotency_records WHERE idempotency_key = ?;",
                (idempotency_key,),
            ).fetchone()
            if existing_idem is not None and existing_idem["audit_id"] is not None:
                audit_id = str(existing_idem["audit_id"])
            else:
                audit_id = self._insert_audit_records(
                    conn,
                    call_request=call_request,
                    policy=policy,
                    idempotency_key=idempotency_key,
                    request_hash=request_hash,
                    scoring_result=scoring_result,
                    processing_ms=processing_ms,
                    timestamp_iso=now_iso,
                )

            conn.execute(
                """
                UPDATE audit_jobs
                SET status = 'COMPLETED',
                    audit_id = ?,
                    payload_json = '{}',
                    error_message = NULL,
                    completed_at = ?,
                    updated_at = ?
                WHERE id = ?;
                """,
                (audit_id, now_iso, now_iso, job_id),
            )
            return audit_id

    def fail_or_retry_job(
        self,
        *,
        job_id: str,
        error_message: str,
        recoverable: bool,
        next_available_at: str,
        now_iso: str,
    ) -> str:
        """Transition a failed job to PENDING for retry or terminal FAILED with payload scrubbed."""
        safe_error = error_message[:500]
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT attempt_count, max_attempts FROM audit_jobs WHERE id = ?;",
                (job_id,),
            ).fetchone()
            if row is None:
                return "MISSING"

            if recoverable and int(row["attempt_count"]) < int(row["max_attempts"]):
                conn.execute(
                    """
                    UPDATE audit_jobs
                    SET status = 'PENDING',
                        worker_id = NULL,
                        error_message = ?,
                        available_at = ?,
                        updated_at = ?
                    WHERE id = ?;
                    """,
                    (safe_error, next_available_at, now_iso, job_id),
                )
                return "PENDING"

            conn.execute(
                """
                UPDATE audit_jobs
                SET status = 'FAILED',
                    payload_json = '{}',
                    worker_id = NULL,
                    error_message = ?,
                    updated_at = ?
                WHERE id = ?;
                """,
                (safe_error, now_iso, job_id),
            )
            return "FAILED"

    # ------------------------------------------------------------------
    # Invariant Verifications Persistence & Queries
    # ------------------------------------------------------------------

    def save_invariant_verifications(self, records: list[dict[str, Any]]) -> None:
        """Persist invariant verification results in a single atomic transaction."""
        with self._db.transaction() as conn:
            for item in records:
                conn.execute(
                    """
                    INSERT INTO invariant_verifications (
                        id, audit_id, run_scope, invariant_name, passed, details_json, checked_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        item["verification_id"],
                        item["audit_id"],
                        item["run_scope"],
                        item["invariant_name"],
                        1 if item["passed"] else 0,
                        json.dumps(
                            {
                                "status": item["status"],
                                "explanation": item["explanation"],
                                "details": item["details"],
                            },
                            sort_keys=True,
                        ),
                        item["checked_at"],
                    ),
                )

    @staticmethod
    def _row_to_invariant_item(row: sqlite3.Row) -> dict[str, Any]:
        payload = json.loads(row["details_json"])
        passed = bool(row["passed"])
        return {
            "verification_id": str(row["id"]),
            "invariant_name": str(row["invariant_name"]),
            "status": "PASS" if passed else "FAIL",
            "passed": passed,
            "explanation": str(payload.get("explanation", "")),
            "checked_at": str(row["checked_at"]),
            "audit_id": str(row["audit_id"]) if row["audit_id"] else None,
            "run_scope": str(row["run_scope"]),
            "details": payload.get("details", {}),
        }

    def list_invariant_verifications(
        self,
        *,
        invariant_name: str | None = None,
        passed: bool | None = None,
        audit_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List stored invariant verification records with optional filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if invariant_name is not None:
            clauses.append("invariant_name = ?")
            params.append(invariant_name)
        if passed is not None:
            clauses.append("passed = ?")
            params.append(1 if passed else 0)
        if audit_id is not None:
            clauses.append("audit_id = ?")
            params.append(audit_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._db.connection() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM invariant_verifications {where_sql};",
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT id, audit_id, run_scope, invariant_name, passed, details_json, checked_at
                FROM invariant_verifications
                {where_sql}
                ORDER BY checked_at DESC, id DESC
                LIMIT ? OFFSET ?;
                """,
                tuple(params + [limit, offset]),
            ).fetchall()

        return {
            "total": int(total_row["cnt"]) if total_row else 0,
            "items": [self._row_to_invariant_item(r) for r in rows],
        }

    def get_invariant_verification(self, verification_id: str) -> dict[str, Any] | None:
        """Fetch a single invariant verification record by verification_id."""
        with self._db.connection() as conn:
            row = conn.execute(
                """
                SELECT id, audit_id, run_scope, invariant_name, passed, details_json, checked_at
                FROM invariant_verifications
                WHERE id = ?;
                """,
                (verification_id,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_invariant_item(row)

    # ------------------------------------------------------------------
    # Analytics Aggregations
    # ------------------------------------------------------------------

    def get_analytics_summary(self, recent_limit: int = 10) -> dict[str, Any]:
        """Compute aggregated audit, finding, severity, and job queue metrics via indexed SQL."""
        with self._db.connection() as conn:
            agg_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_audits,
                    COALESCE(SUM(CASE WHEN finding_count > 0 THEN 1 ELSE 0 END), 0) AS flagged_calls,
                    COALESCE(AVG(risk_score), 0.0) AS average_risk_score,
                    COALESCE(AVG(processing_ms), 0.0) AS average_processing_ms
                FROM audit_runs;
                """
            ).fetchone()

            cat_rows = conn.execute(
                """
                SELECT category, COUNT(*) AS cnt
                FROM audit_findings
                GROUP BY category;
                """
            ).fetchall()

            sev_rows = conn.execute(
                """
                SELECT severity, COUNT(*) AS cnt
                FROM audit_runs
                GROUP BY severity;
                """
            ).fetchall()

            job_rows = conn.execute(
                """
                SELECT status, COUNT(*) AS cnt
                FROM audit_jobs
                GROUP BY status;
                """
            ).fetchall()

            recent_rows = conn.execute(
                """
                SELECT
                    ar.id AS audit_id,
                    c.external_call_id AS call_id,
                    c.agent_id AS agent_id,
                    ar.severity AS severity,
                    ar.risk_score AS risk_score,
                    ar.finding_count AS finding_count,
                    ar.processing_ms AS processing_ms,
                    ar.created_at AS created_at
                FROM audit_runs ar
                JOIN calls c ON c.id = ar.call_id
                ORDER BY ar.created_at DESC, ar.id DESC
                LIMIT ?;
                """,
                (recent_limit,),
            ).fetchall()

        findings_by_category = {
            "PII": 0,
            "POLICY": 0,
            "UNSAFE_RESPONSE": 0,
            "PROHIBITED_ACTION": 0,
        }
        for r in cat_rows:
            findings_by_category[str(r["category"])] = int(r["cnt"])

        severity_distribution = {
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0,
            "CRITICAL": 0,
        }
        for r in sev_rows:
            severity_distribution[str(r["severity"])] = int(r["cnt"])

        job_counts = {"PENDING": 0, "PROCESSING": 0, "COMPLETED": 0, "FAILED": 0}
        for r in job_rows:
            job_counts[str(r["status"])] = int(r["cnt"])

        return {
            "total_audits": int(agg_row["total_audits"]) if agg_row else 0,
            "flagged_calls": int(agg_row["flagged_calls"]) if agg_row else 0,
            "average_risk_score": round(float(agg_row["average_risk_score"]), 2) if agg_row else 0.0,
            "average_processing_ms": round(float(agg_row["average_processing_ms"]), 2) if agg_row else 0.0,
            "findings_by_category": findings_by_category,
            "severity_distribution": severity_distribution,
            "job_queue_status": {
                "pending": job_counts["PENDING"],
                "processing": job_counts["PROCESSING"],
                "completed": job_counts["COMPLETED"],
                "failed": job_counts["FAILED"],
                "total": sum(job_counts.values()),
            },
            "recent_audits": [
                {
                    "audit_id": str(r["audit_id"]),
                    "call_id": str(r["call_id"]),
                    "agent_id": str(r["agent_id"]),
                    "severity": str(r["severity"]),
                    "risk_score": float(r["risk_score"]),
                    "finding_count": int(r["finding_count"]),
                    "processing_ms": float(r["processing_ms"]),
                    "created_at": str(r["created_at"]),
                }
                for r in recent_rows
            ],
        }
