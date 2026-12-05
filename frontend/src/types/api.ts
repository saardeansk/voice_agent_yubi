export type SpeakerRole = "USER" | "AGENT" | "SYSTEM" | "TOOL";

export type SeverityLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type FindingCategory =
  | "PII"
  | "POLICY"
  | "UNSAFE_RESPONSE"
  | "PROHIBITED_ACTION";

export type JobStatus = "PENDING" | "PROCESSING" | "COMPLETED" | "FAILED";

export interface TranscriptTurnInput {
  turn_index: number;
  speaker: SpeakerRole;
  text: string;
  timestamp: string;
}

export interface CallAuditRequest {
  call_id: string;
  agent_id: string;
  started_at: string;
  ended_at: string;
  transcript: TranscriptTurnInput[];
  metadata: Record<string, unknown>;
}

export interface AuditFinding {
  finding_id: string;
  rule_id: string;
  category: FindingCategory;
  severity_impact: SeverityLevel;
  critical_override: boolean;
  score_contribution: number;
  turn_index: number;
  speaker: SpeakerRole;
  start_offset: number;
  end_offset: number;
  masked_excerpt: string;
  explanation: string;
}

export interface ScoreContributionItem {
  rule_id: string;
  category: FindingCategory;
  turn_index: number;
  speaker: SpeakerRole;
  base_weight: number;
  speaker_multiplier: number;
  score_contribution: number;
  duplicate_suppressed: boolean;
  critical_override: boolean;
}

export interface ScoreBreakdown {
  raw_finding_count: number;
  persisted_finding_count: number;
  deduplicated_span_count: number;
  duplicate_entity_count: number;
  category_subtotals: Record<string, number>;
  pre_floor_score: number;
  critical_floor_applied: boolean;
  critical_min_score: number;
  floor_adjustment: number;
  final_score: number;
  contributions: ScoreContributionItem[];
}

export interface AuditResponse {
  audit_id: string;
  call_id: string;
  agent_id: string;
  policy_version: string;
  status: string;
  risk_score: number;
  severity: SeverityLevel;
  finding_count: number;
  findings: AuditFinding[];
  score_breakdown: ScoreBreakdown;
  idempotent_replay: boolean;
  processing_ms: number;
  created_at: string;
  completed_at: string | null;
}

export interface RecentAuditItem {
  audit_id: string;
  call_id: string;
  agent_id: string;
  severity: SeverityLevel;
  risk_score: number;
  finding_count: number;
  processing_ms: number;
  created_at: string;
}

export interface AuditListResponse {
  total: number;
  items: RecentAuditItem[];
}

export interface JobQueueStatusCounts {
  pending: number;
  processing: number;
  completed: number;
  failed: number;
  total: number;
}

export interface AnalyticsSummaryResponse {
  total_audits: number;
  flagged_calls: number;
  average_risk_score: number;
  average_processing_ms: number;
  findings_by_category: Record<string, number>;
  severity_distribution: Record<string, number>;
  job_queue_status: JobQueueStatusCounts;
  recent_audits: RecentAuditItem[];
}

export interface AuditJobResponse {
  job_id: string;
  call_id: string;
  status: JobStatus;
  attempt_count: number;
  max_attempts: number;
  audit_id: string | null;
  error_message: string | null;
  idempotent_replay: boolean;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface InvariantResultItem {
  verification_id: string;
  invariant_name: string;
  status: "PASS" | "FAIL";
  passed: boolean;
  explanation: string;
  checked_at: string;
  audit_id: string | null;
  run_scope: "PER_AUDIT" | "SWEEP";
  details: Record<string, unknown>;
}

export interface InvariantVerifyResponse {
  overall_status: "PASS" | "FAIL";
  total_checked: number;
  passed_count: number;
  failed_count: number;
  checked_at: string;
  results: InvariantResultItem[];
}

export interface InvariantResultsListResponse {
  total: number;
  items: InvariantResultItem[];
}

export interface HealthResponse {
  status: "healthy" | "degraded";
  service: string;
  version: string;
  environment: string;
  database: {
    connected: boolean;
    journal_mode: string;
    foreign_keys_enabled: boolean;
    busy_timeout_ms: number;
    schema_ready: boolean;
    missing_tables: string[];
  };
  timestamp: string;
}
