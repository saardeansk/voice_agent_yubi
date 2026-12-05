import { useEffect, useRef, useState } from "react";
import { JobStatusBadge } from "../components/SeverityBadge";
import { EmptyState, ErrorBanner } from "../components/StateBanner";
import { TranscriptForm } from "../components/TranscriptForm";
import { apiClient } from "../services/apiClient";
import type { AuditJobResponse, CallAuditRequest } from "../types/api";

interface AsyncAuditPageProps {
  onInspectAudit: (auditId: string) => void;
}

const STORAGE_KEY = "voiceguard_tracked_jobs";

function loadStoredJobs(): AuditJobResponse[] {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as AuditJobResponse[]) : [];
  } catch {
    return [];
  }
}

function isTerminal(job: AuditJobResponse): boolean {
  return job.status === "COMPLETED" || job.status === "FAILED";
}

export function AsyncAuditPage({ onInspectAudit }: AsyncAuditPageProps) {
  const [jobs, setJobs] = useState<AuditJobResponse[]>(loadStoredJobs);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lookupJobId, setLookupJobId] = useState("");

  const jobsRef = useRef(jobs);
  jobsRef.current = jobs;

  useEffect(() => {
    try {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(jobs.slice(0, 30)));
    } catch {
      // Ignore storage quota issues.
    }
  }, [jobs]);

  const hasActiveJobs = jobs.some((job) => !isTerminal(job));

  useEffect(() => {
    if (!hasActiveJobs) return;

    let cancelled = false;
    const poll = async () => {
      const active = jobsRef.current.filter((j) => !isTerminal(j));
      if (active.length === 0) return;

      const updates = await Promise.all(
        active.map(async (job) => {
          try {
            return await apiClient.getAuditJob(job.job_id);
          } catch {
            return job;
          }
        })
      );

      if (cancelled) return;
      const byId = new Map(updates.map((u) => [u.job_id, u]));
      setJobs((prev) => prev.map((item) => byId.get(item.job_id) ?? item));
    };

    const timer = window.setInterval(() => {
      void poll();
    }, 1000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [hasActiveJobs]);

  async function handleEnqueue(
    payload: CallAuditRequest,
    idempotencyKey?: string
  ) {
    setSubmitting(true);
    setError(null);
    try {
      const job = await apiClient.submitAsyncAudit(payload, idempotencyKey);
      setJobs((prev) => {
        const filtered = prev.filter((item) => item.job_id !== job.job_id);
        return [job, ...filtered];
      });
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Failed to enqueue asynchronous audit job."
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleLookupJob() {
    const trimmed = lookupJobId.trim();
    if (!trimmed) return;
    setError(null);
    try {
      const job = await apiClient.getAuditJob(trimmed);
      setJobs((prev) => {
        const filtered = prev.filter((item) => item.job_id !== job.job_id);
        return [job, ...filtered];
      });
      setLookupJobId("");
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to fetch job status."
      );
    }
  }

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h1>Asynchronous Audit Queue</h1>
          <p className="muted">
            Enqueue background audits into the persistent SQLite job queue. Active
            jobs poll automatically until COMPLETED or FAILED.
          </p>
        </div>
      </div>

      <TranscriptForm
        submitLabel="Enqueue Async Audit"
        submitting={submitting}
        onSubmit={handleEnqueue}
      />

      {error && <ErrorBanner message={error} />}

      <section className="card">
        <div className="card-header-row">
          <div>
            <h2>Tracked Jobs ({jobs.length})</h2>
            <p className="muted">
              {hasActiveJobs
                ? "Polling active PENDING / PROCESSING jobs..."
                : "Polling idle — all tracked jobs are in terminal states."}
            </p>
          </div>
          <div className="lookup-row">
            <input
              type="text"
              value={lookupJobId}
              onChange={(e) => setLookupJobId(e.target.value)}
              placeholder="Lookup existing Job ID..."
              aria-label="Lookup existing Job ID"
            />
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void handleLookupJob()}
            >
              Fetch Job
            </button>
          </div>
        </div>

        {jobs.length === 0 ? (
          <EmptyState
            title="No background jobs tracked"
            description="Enqueue a transcript above to monitor PENDING, PROCESSING, COMPLETED, or FAILED job transitions."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Job ID</th>
                  <th>Call ID</th>
                  <th>Status</th>
                  <th>Attempts</th>
                  <th>Audit ID / Error</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((job) => (
                  <tr key={job.job_id}>
                    <td className="mono">{job.job_id}</td>
                    <td className="mono">{job.call_id}</td>
                    <td>
                      <JobStatusBadge status={job.status} />
                    </td>
                    <td className="mono">
                      {job.attempt_count} / {job.max_attempts}
                    </td>
                    <td>
                      {job.audit_id ? (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm mono"
                          onClick={() => onInspectAudit(job.audit_id!)}
                        >
                          View {job.audit_id.slice(0, 12)}...
                        </button>
                      ) : job.error_message ? (
                        <span className="text-danger">{job.error_message}</span>
                      ) : (
                        <span className="muted">Pending execution</span>
                      )}
                    </td>
                    <td>{new Date(job.updated_at).toLocaleString()}</td>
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
