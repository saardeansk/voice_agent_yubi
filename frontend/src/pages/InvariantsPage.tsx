import { useCallback, useEffect, useState } from "react";
import { InvariantStatusBadge } from "../components/SeverityBadge";
import { EmptyState, ErrorBanner, LoadingState } from "../components/StateBanner";
import { apiClient, ApiError } from "../services/apiClient";
import type {
  InvariantResultItem,
  InvariantVerifyResponse,
} from "../types/api";

export function InvariantsPage() {
  const [auditIdScope, setAuditIdScope] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [latestRun, setLatestRun] = useState<InvariantVerifyResponse | null>(null);

  const [history, setHistory] = useState<InvariantResultItem[]>([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [statusFilter, setStatusFilter] = useState<"PASS" | "FAIL" | "">("");
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [selectedItem, setSelectedItem] = useState<InvariantResultItem | null>(
    null
  );

  const loadHistory = useCallback(
    async (signal?: AbortSignal) => {
      setHistoryLoading(true);
      setHistoryError(null);
      try {
        const res = await apiClient.listInvariantResults(
          { status: statusFilter, limit: 35, offset: 0 },
          signal
        );
        setHistory(res.items);
        setHistoryTotal(res.total);
      } catch (err) {
        if (err instanceof ApiError && err.message === "Request cancelled.") return;
        setHistoryError(
          err instanceof Error
            ? err.message
            : "Failed to load previous verification results."
        );
      } finally {
        setHistoryLoading(false);
      }
    },
    [statusFilter]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadHistory(controller.signal);
    return () => controller.abort();
  }, [loadHistory]);

  async function handleRunVerification() {
    setVerifying(true);
    setVerifyError(null);
    try {
      const response = await apiClient.verifyInvariants(
        auditIdScope.trim() || undefined
      );
      setLatestRun(response);
      await loadHistory();
    } catch (err) {
      setVerifyError(
        err instanceof Error
          ? err.message
          : "Failed to execute invariant verification."
      );
    } finally {
      setVerifying(false);
    }
  }

  async function handleInspectResult(verificationId: string) {
    try {
      const item = await apiClient.getInvariantResultById(verificationId);
      setSelectedItem(item);
    } catch (err) {
      setHistoryError(
        err instanceof Error ? err.message : "Failed to load verification detail."
      );
    }
  }

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h1>Automated Invariant Verification</h1>
          <p className="muted">
            Verify all seven safety, mathematical, privacy, and concurrency
            invariants against live SQLite persistence.
          </p>
        </div>
      </div>

      <section className="card">
        <div className="verify-controls">
          <label className="field verify-scope-input">
            <span>Optional Audit ID Scope (leave blank for full sweep)</span>
            <input
              type="text"
              value={auditIdScope}
              onChange={(e) => setAuditIdScope(e.target.value)}
              placeholder="All persisted audits (system-wide sweep)"
            />
          </label>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleRunVerification()}
            disabled={verifying}
          >
            {verifying ? "Verifying Invariants..." : "Run Invariant Verification"}
          </button>
        </div>

        {verifyError && <ErrorBanner message={verifyError} />}

        {latestRun && (
          <div className="verify-results-block">
            <div className="card-header-row">
              <div className="title-with-badge">
                <h2>Latest Verification Run</h2>
                <InvariantStatusBadge status={latestRun.overall_status} />
              </div>
              <span className="muted">
                {latestRun.passed_count} passed / {latestRun.failed_count} failed |{" "}
                {new Date(latestRun.checked_at).toLocaleString()}
              </span>
            </div>

            <div className="invariants-grid">
              {latestRun.results.map((item) => (
                <article key={item.verification_id} className="invariant-card">
                  <div className="invariant-card-top">
                    <span className="mono">{item.invariant_name}</span>
                    <InvariantStatusBadge status={item.status} />
                  </div>
                  <p>{item.explanation}</p>
                  <div className="muted small-text">
                    Checked: {new Date(item.checked_at).toLocaleString()}
                    {item.audit_id ? ` | Audit: ${item.audit_id}` : ""}
                  </div>
                </article>
              ))}
            </div>
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-header-row">
          <div>
            <h2>Previous Verification Results ({historyTotal})</h2>
            <p className="muted">
              Persisted invariant audit trail stored in SQLite.
            </p>
          </div>
          <div className="btn-group">
            <select
              aria-label="Filter invariant history by status"
              value={statusFilter}
              onChange={(e) =>
                setStatusFilter(e.target.value as "PASS" | "FAIL" | "")
              }
            >
              <option value="">All Statuses</option>
              <option value="PASS">PASS</option>
              <option value="FAIL">FAIL</option>
            </select>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void loadHistory()}
              disabled={historyLoading}
            >
              Refresh
            </button>
          </div>
        </div>

        {historyError && (
          <ErrorBanner message={historyError} onRetry={() => void loadHistory()} />
        )}

        {historyLoading && history.length === 0 ? (
          <LoadingState label="Loading verification history..." />
        ) : history.length === 0 ? (
          <EmptyState
            title="No invariant checks recorded yet"
            description="Click Run Invariant Verification above to execute and store a verification sweep."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table data-table-clickable">
              <thead>
                <tr>
                  <th>Invariant Name</th>
                  <th>Status</th>
                  <th>Scope</th>
                  <th>Explanation</th>
                  <th>Verified At</th>
                </tr>
              </thead>
              <tbody>
                {history.map((row) => (
                  <tr
                    key={row.verification_id}
                    onClick={() => void handleInspectResult(row.verification_id)}
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        void handleInspectResult(row.verification_id);
                      }
                    }}
                  >
                    <td className="mono">{row.invariant_name}</td>
                    <td>
                      <InvariantStatusBadge status={row.status} />
                    </td>
                    <td>{row.run_scope}</td>
                    <td>{row.explanation}</td>
                    <td>{new Date(row.checked_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {selectedItem && (
          <div className="excerpt-box detail-json-box">
            <div className="card-header-row">
              <strong className="mono">
                {selectedItem.invariant_name} ({selectedItem.verification_id})
              </strong>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setSelectedItem(null)}
              >
                Dismiss
              </button>
            </div>
            <pre className="mono pre-details">
              {JSON.stringify(selectedItem.details, null, 2)}
            </pre>
          </div>
        )}
      </section>
    </div>
  );
}
