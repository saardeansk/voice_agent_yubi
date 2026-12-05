import type { AuditResponse } from "../types/api";
import { SeverityBadge } from "./SeverityBadge";

export function AuditDetailPanel({ audit }: { audit: AuditResponse }) {
  const { score_breakdown: breakdown } = audit;

  return (
    <div className="card audit-detail">
      <div className="card-header-row">
        <div>
          <div className="title-with-badge">
            <h2>Audit Result</h2>
            <SeverityBadge severity={audit.severity} />
            {audit.idempotent_replay && (
              <span className="badge badge-info">Idempotent Replay</span>
            )}
          </div>
          <p className="muted mono">
            Audit ID: {audit.audit_id} | Call ID: {audit.call_id} | Policy:{" "}
            {audit.policy_version}
          </p>
        </div>
        <div className="score-box">
          <span className="score-label">Risk Score</span>
          <strong className="score-value">{audit.risk_score.toFixed(1)}</strong>
          <span className="muted">/ 100</span>
        </div>
      </div>

      <div className="score-bar-track" aria-label={`Risk score ${audit.risk_score} out of 100`}>
        <div
          className={`score-bar-fill severity-fill-${audit.severity.toLowerCase()}`}
          style={{ width: `${Math.min(100, Math.max(0, audit.risk_score))}%` }}
        />
      </div>

      <div className="meta-strip">
        <div>
          <span className="muted">Agent:</span>{" "}
          <span className="mono">{audit.agent_id}</span>
        </div>
        <div>
          <span className="muted">Findings:</span>{" "}
          <strong>{audit.finding_count}</strong>
        </div>
        <div>
          <span className="muted">Latency:</span>{" "}
          <span>{audit.processing_ms.toFixed(2)} ms</span>
        </div>
        <div>
          <span className="muted">Created:</span>{" "}
          <span>{new Date(audit.created_at).toLocaleString()}</span>
        </div>
      </div>

      <section className="section-block">
        <h3>Detected Findings ({audit.findings.length})</h3>
        {audit.findings.length === 0 ? (
          <div className="state-box state-empty">
            <strong>No violations detected</strong>
            <p className="muted">
              This transcript passed all configured PII, policy, and safety checks.
            </p>
          </div>
        ) : (
          <div className="findings-list">
            {audit.findings.map((finding) => (
              <article key={finding.finding_id} className="finding-card">
                <div className="finding-header">
                  <div className="finding-tags">
                    <span className="mono rule-tag">{finding.rule_id}</span>
                    <span className="badge badge-neutral">{finding.category}</span>
                    <SeverityBadge severity={finding.severity_impact} />
                    {finding.critical_override && (
                      <span className="badge badge-fail">Critical Floor</span>
                    )}
                  </div>
                  <span className="mono score-delta">
                    +{finding.score_contribution.toFixed(1)} pts
                  </span>
                </div>

                <p className="finding-explanation">{finding.explanation}</p>

                <div className="finding-meta-row">
                  <span>
                    Turn <strong>#{finding.turn_index}</strong> ({finding.speaker})
                  </span>
                  <span className="mono">
                    Offsets [{finding.start_offset}..{finding.end_offset}]
                  </span>
                </div>

                <div className="excerpt-box">
                  <span className="muted excerpt-label">Redacted Evidence:</span>
                  <code className="excerpt-text">{finding.masked_excerpt}</code>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="section-block">
        <h3>Score Contribution Breakdown</h3>
        <div className="breakdown-stats">
          <div className="mini-stat">
            <span className="muted">Pre-Floor Score</span>
            <strong>{breakdown.pre_floor_score.toFixed(2)}</strong>
          </div>
          <div className="mini-stat">
            <span className="muted">Critical Floor Applied</span>
            <strong>
              {breakdown.critical_floor_applied
                ? `Yes (+${breakdown.floor_adjustment.toFixed(2)})`
                : "No"}
            </strong>
          </div>
          <div className="mini-stat">
            <span className="muted">Duplicates Suppressed</span>
            <strong>
              {breakdown.deduplicated_span_count + breakdown.duplicate_entity_count}
            </strong>
          </div>
          <div className="mini-stat">
            <span className="muted">Final Score</span>
            <strong>{breakdown.final_score.toFixed(2)}</strong>
          </div>
        </div>

        {breakdown.contributions.length > 0 && (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rule ID</th>
                  <th>Category</th>
                  <th>Turn / Speaker</th>
                  <th>Base Weight</th>
                  <th>Multiplier</th>
                  <th>Contribution</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {breakdown.contributions.map((item, idx) => (
                  <tr key={`${item.rule_id}-${item.turn_index}-${idx}`}>
                    <td className="mono">{item.rule_id}</td>
                    <td>{item.category}</td>
                    <td>
                      #{item.turn_index} ({item.speaker})
                    </td>
                    <td>{item.base_weight.toFixed(1)}</td>
                    <td>{item.speaker_multiplier.toFixed(2)}x</td>
                    <td className="mono">
                      {item.score_contribution.toFixed(2)}
                    </td>
                    <td>
                      {item.duplicate_suppressed ? (
                        <span className="badge badge-neutral">
                          Duplicate Suppressed
                        </span>
                      ) : (
                        <span className="badge badge-info">Applied</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
