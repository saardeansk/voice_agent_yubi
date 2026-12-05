import { useCallback, useEffect, useState } from "react";
import { SeverityBadge } from "../components/SeverityBadge";
import { EmptyState, ErrorBanner, LoadingState } from "../components/StateBanner";
import { apiClient, ApiError } from "../services/apiClient";
import type { AnalyticsSummaryResponse, SeverityLevel } from "../types/api";

interface OverviewPageProps {
  onSelectAudit: (auditId: string) => void;
}

const SEVERITIES: SeverityLevel[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const CATEGORIES = [
  "PII",
  "POLICY",
  "UNSAFE_RESPONSE",
  "PROHIBITED_ACTION",
];

export function OverviewPage({ onSelectAudit }: OverviewPageProps) {
  const [summary, setSummary] = useState<AnalyticsSummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadSummary = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.getAnalyticsSummary(10, signal);
      setSummary(data);
    } catch (err) {
      if (err instanceof ApiError && err.message === "Request cancelled.") return;
      setError(
        err instanceof Error ? err.message : "Failed to load analytics summary."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadSummary(controller.signal);
    return () => controller.abort();
  }, [loadSummary]);

  if (loading && !summary) {
    return <LoadingState label="Loading security analytics..." />;
  }

  const totalAudits = summary?.total_audits ?? 0;
  const flaggedCalls = summary?.flagged_calls ?? 0;
  const flaggedRate =
    totalAudits > 0 ? ((flaggedCalls / totalAudits) * 100).toFixed(1) : "0.0";

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h1>Security Analytics Overview</h1>
          <p className="muted">
            Live telemetry from SQLite audit records, policy detections, and the
            background job queue.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void loadSummary()}
          disabled={loading}
        >
          {loading ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void loadSummary()} />}

      {summary && (
        <>
          <div className="kpi-grid">
            <div className="card kpi-card">
              <span className="muted kpi-label">Total Audits</span>
              <strong className="kpi-value">{summary.total_audits}</strong>
              <span className="muted kpi-sub">Completed safety evaluations</span>
            </div>
            <div className="card kpi-card">
              <span className="muted kpi-label">Flagged Calls</span>
              <strong className="kpi-value">{summary.flagged_calls}</strong>
              <span className="muted kpi-sub">{flaggedRate}% of total audits</span>
            </div>
            <div className="card kpi-card">
              <span className="muted kpi-label">Avg Risk Score</span>
              <strong className="kpi-value">
                {summary.average_risk_score.toFixed(1)}
              </strong>
              <span className="muted kpi-sub">Scale 0.0 to 100.0</span>
            </div>
            <div className="card kpi-card">
              <span className="muted kpi-label">Avg Latency</span>
              <strong className="kpi-value">
                {summary.average_processing_ms.toFixed(2)} ms
              </strong>
              <span className="muted kpi-sub">In-process rule evaluation</span>
            </div>
          </div>

          <div className="two-col-grid">
            <section className="card">
              <h2>Severity Distribution</h2>
              <div className="metric-bars">
                {SEVERITIES.map((sev) => {
                  const count = summary.severity_distribution[sev] ?? 0;
                  const pct = totalAudits > 0 ? (count / totalAudits) * 100 : 0;
                  return (
                    <div key={sev} className="bar-row">
                      <div className="bar-label-row">
                        <SeverityBadge severity={sev} />
                        <span className="mono">
                          {count} ({pct.toFixed(0)}%)
                        </span>
                      </div>
                      <div className="score-bar-track">
                        <div
                          className={`score-bar-fill severity-fill-${sev.toLowerCase()}`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>

            <section className="card">
              <h2>Findings by Category</h2>
              <div className="category-grid">
                {CATEGORIES.map((cat) => (
                  <div key={cat} className="mini-stat">
                    <span className="muted">{cat}</span>
                    <strong className="stat-big">
                      {summary.findings_by_category[cat] ?? 0}
                    </strong>
                  </div>
                ))}
              </div>

              <h3 className="subsection-title">Job Queue Status</h3>
              <div className="queue-pill-grid">
                <div className="mini-stat">
                  <span className="muted">PENDING</span>
                  <strong>{summary.job_queue_status.pending}</strong>
                </div>
                <div className="mini-stat">
                  <span className="muted">PROCESSING</span>
                  <strong>{summary.job_queue_status.processing}</strong>
                </div>
                <div className="mini-stat">
                  <span className="muted">COMPLETED</span>
                  <strong>{summary.job_queue_status.completed}</strong>
                </div>
                <div className="mini-stat">
                  <span className="muted">FAILED</span>
                  <strong>{summary.job_queue_status.failed}</strong>
                </div>
              </div>
            </section>
          </div>

          <section className="card">
            <div className="card-header-row">
              <h2>Recent Audit Activity</h2>
              <span className="muted">
                Showing latest {summary.recent_audits.length} records
              </span>
            </div>

            {summary.recent_audits.length === 0 ? (
              <EmptyState
                title="No audits recorded yet"
                description="Submit a transcript from Transcript Audit or Async Audit Jobs to populate analytics."
              />
            ) : (
              <div className="table-wrap">
                <table className="data-table data-table-clickable">
                  <thead>
                    <tr>
                      <th>Audit ID</th>
                      <th>Call ID</th>
                      <th>Agent ID</th>
                      <th>Risk Score</th>
                      <th>Severity</th>
                      <th>Findings</th>
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.recent_audits.map((row) => (
                      <tr
                        key={row.audit_id}
                        onClick={() => onSelectAudit(row.audit_id)}
                        tabIndex={0}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            onSelectAudit(row.audit_id);
                          }
                        }}
                      >
                        <td className="mono">{row.audit_id.slice(0, 12)}...</td>
                        <td className="mono">{row.call_id}</td>
                        <td className="mono">{row.agent_id}</td>
                        <td className="mono">{row.risk_score.toFixed(1)}</td>
                        <td>
                          <SeverityBadge severity={row.severity} />
                        </td>
                        <td>{row.finding_count}</td>
                        <td>{new Date(row.created_at).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
