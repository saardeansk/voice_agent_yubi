import { useState } from "react";
import { AuditDetailPanel } from "../components/AuditDetailPanel";
import { ErrorBanner } from "../components/StateBanner";
import { TranscriptForm } from "../components/TranscriptForm";
import { apiClient } from "../services/apiClient";
import type { AuditResponse, CallAuditRequest } from "../types/api";

export function AuditSubmitPage() {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AuditResponse | null>(null);

  async function handleSubmit(
    payload: CallAuditRequest,
    idempotencyKey?: string
  ) {
    setSubmitting(true);
    setError(null);
    try {
      const response = await apiClient.submitSyncAudit(payload, idempotencyKey);
      setResult(response);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to submit transcript audit."
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h1>Transcript Safety Audit</h1>
          <p className="muted">
            Submit a voice-agent transcript for synchronous PII, policy, and
            safety evaluation. Raw PII is redacted before persistence and display.
          </p>
        </div>
      </div>

      <TranscriptForm
        submitLabel="Run Safety Audit"
        submitting={submitting}
        onSubmit={handleSubmit}
      />

      {error && <ErrorBanner message={error} />}

      {result && <AuditDetailPanel audit={result} />}
    </div>
  );
}
