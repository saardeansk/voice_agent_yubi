import { useCallback, useEffect, useMemo, useState } from "react";
import { AuditDetailPanel } from "../components/AuditDetailPanel";
import { SeverityBadge } from "../components/SeverityBadge";
import { EmptyState, ErrorBanner, LoadingState } from "../components/StateBanner";
import { apiClient, ApiError } from "../services/apiClient";
import type { AuditResponse, RecentAuditItem, SeverityLevel } from "../types/api";

interface AuditHistoryPageProps {
  initialAuditId?: string | null;
  onClearInitialAudit?: () => void;
}

const SEVERITIES: Array<SeverityLevel | ""> = [
  "",
  "LOW",
  "MEDIUM",
  "HIGH",
  "CRITICAL",
];

export function AuditHistoryPage({
  initialAuditId,
  onClearInitialAudit,
}: AuditHistoryPageProps) {
  const [items, setItems] = useState<RecentAuditItem[]>([]);
  const [total, setTotal] = useState(0);
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | "">("");
  const [searchQuery, setSearchQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const limit = 20;

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedAudit, setSelectedAudit] = useState<AuditResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const fetchList = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await apiClient.listAudits(
          { severity: severityFilter, limit, offset },
          signal
        );
        setItems(res.items);
        setTotal(res.total);
      } catch (err) {
        if (err instanceof ApiError && err.message === "Request cancelled.") return;
        setError(
          err instanceof Error ? err.message : "Failed to load audit history."
        );
      } finally {
        setLoading(false);
      }
    },
    [severityFilter, offset]
  );

  const loadAuditDetail = useCallback(async (auditId: string) => {
    setDetailLoading(true);
    setDetailError(null);
    try {
      const detail = await apiClient.getAuditById(auditId);
      setSelectedAudit(detail);
    } catch (err) {
      setDetailError(
        err instanceof Error ? err.message : "Failed to fetch audit details."
      );
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void fetchList(controller.signal);
    return () => controller.abort();
  }, [fetchList]);

  useEffect(() => {
    if (initialAuditId) {
      void loadAuditDetail(initialAuditId);
      onClearInitialAudit?.();
    }
  }, [initialAuditId, loadAuditDetail, onClearInitialAudit]);

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.audit_id.toLowerCase().includes(q) ||
        item.call_id.toLowerCase().includes(q) ||
        item.agent_id.toLowerCase().includes(q)
    );
  }, [items, searchQuery]);

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h1>Audit History</h1>
          <p className="muted">
            Search and filter persisted safety audits. Select any row to inspect
            findings and score contributions.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void fetchList()}
          disabled={loading}
        >
          Refresh
        </button>
      </div>

      <div className="card filter-bar">
        <label className="field filter-search">
          <span>Search Audit ID, Call ID, or Agent ID</span>
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter displayed records..."
          />
        </label>

        <label className="field filter-select">
          <span>Severity</span>
          <select
            value={severityFilter}
            onChange={(e) => {
              setOffset(0);
              setSeverityFilter(e.target.value as SeverityLevel | "");
            }}
          >
            {SEVERITIES.map((sev) => (
              <option key={sev || "ALL"} value={sev}>
                {sev || "All Severities"}
              </option>
            ))}
          </select>
        </label>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void fetchList()} />}

      {loading && items.length === 0 ? (
        <LoadingState label="Loading audit records..." />
      ) : filteredItems.length === 0 ? (
        <EmptyState
          title="No matching audits found"
          description="Try clearing the search query or severity filter, or submit a new transcript audit."
        />
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table className="data-table data-table-clickable">
              <thead>
                <tr>
                  <th>Audit ID</th>
                  <th>Call ID</th>
                  <th>Risk Score</th>
                  <th>Severity</th>
                  <th>Findings</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {filteredItems.map((row) => {
                  const isSelected = selectedAudit?.audit_id === row.audit_id;
                  return (
                    <tr
                      key={row.audit_id}
                      className={isSelected ? "row-selected" : undefined}
                      onClick={() => void loadAuditDetail(row.audit_id)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          void loadAuditDetail(row.audit_id);
                        }
                      }}
                    >
                      <td className="mono">{row.audit_id}</td>
                      <td>
                        <div className="mono">{row.call_id}</div>
                        <div className="muted small-text">{row.agent_id}</div>
                      </td>
                      <td className="mono">{row.risk_score.toFixed(1)}</td>
                      <td>
                        <SeverityBadge severity={row.severity} />
                      </td>
                      <td>{row.finding_count}</td>
                      <td>{new Date(row.created_at).toLocaleString()}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="pagination-row">
            <span className="muted">
              Showing {offset + 1}–{Math.min(offset + limit, total)} of {total}
            </span>
            <div className="btn-group">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={offset === 0 || loading}
                onClick={() => setOffset((prev) => Math.max(0, prev - limit))}
              >
                Previous
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={offset + limit >= total || loading}
                onClick={() => setOffset((prev) => prev + limit)}
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}

      {detailLoading && <LoadingState label="Loading detailed findings..." />}
      {detailError && <ErrorBanner message={detailError} />}
      {selectedAudit && !detailLoading && (
        <div className="detail-wrapper">
          <div className="detail-close-row">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setSelectedAudit(null)}
            >
              Close Details
            </button>
          </div>
          <AuditDetailPanel audit={selectedAudit} />
        </div>
      )}
    </div>
  );
}
