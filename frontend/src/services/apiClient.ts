import type {
  AnalyticsSummaryResponse,
  AuditJobResponse,
  AuditListResponse,
  AuditResponse,
  CallAuditRequest,
  HealthResponse,
  InvariantResultItem,
  InvariantResultsListResponse,
  InvariantVerifyResponse,
  SeverityLevel,
} from "../types/api";

const envBaseUrl = import.meta.env.VITE_API_BASE_URL;
const RAW_BASE_URL =
  envBaseUrl === undefined ? "http://127.0.0.1:8000" : envBaseUrl.trim();
export const API_BASE_URL =
  RAW_BASE_URL === "/" ? "" : RAW_BASE_URL.replace(/\/+$/, "");

export class ApiError extends Error {
  readonly statusCode: number;
  readonly details?: unknown;

  constructor(message: string, statusCode: number, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.statusCode = statusCode;
    this.details = details;
  }
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const url = `${API_BASE_URL}${path}`;
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  let response: Response;
  try {
    response = await fetch(url, {
      ...options,
      headers,
    });
  } catch (err) {
    const message =
      err instanceof Error && err.name === "AbortError"
        ? "Request cancelled."
        : `Unable to reach VoiceGuard API${API_BASE_URL ? ` at ${API_BASE_URL}` : ""}. Ensure the backend server is running.`;
    throw new ApiError(message, 0);
  }

  let body: unknown = null;
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    try {
      body = await response.json();
    } catch {
      body = null;
    }
  }

  if (!response.ok) {
    const errObj = (body && typeof body === "object" ? body : {}) as Record<
      string,
      unknown
    >;
    const detailMsg =
      typeof errObj.message === "string"
        ? errObj.message
        : typeof errObj.detail === "string"
          ? errObj.detail
          : `API request failed with status ${response.status}.`;
    throw new ApiError(detailMsg, response.status, errObj.details);
  }

  return body as T;
}

export const apiClient = {
  getHealth(signal?: AbortSignal): Promise<HealthResponse> {
    return requestJson<HealthResponse>("/api/v1/health", { signal });
  },

  getAnalyticsSummary(
    recentLimit = 10,
    signal?: AbortSignal
  ): Promise<AnalyticsSummaryResponse> {
    return requestJson<AnalyticsSummaryResponse>(
      `/api/v1/analytics/summary?recent_limit=${recentLimit}`,
      { signal }
    );
  },

  submitSyncAudit(
    payload: CallAuditRequest,
    idempotencyKey?: string
  ): Promise<AuditResponse> {
    const headers: Record<string, string> = {};
    if (idempotencyKey && idempotencyKey.trim()) {
      headers["Idempotency-Key"] = idempotencyKey.trim();
    }
    return requestJson<AuditResponse>("/api/v1/audits", {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    });
  },

  listAudits(
    params: { severity?: SeverityLevel | ""; limit?: number; offset?: number } = {},
    signal?: AbortSignal
  ): Promise<AuditListResponse> {
    const query = new URLSearchParams();
    if (params.severity) query.set("severity", params.severity);
    if (params.limit !== undefined) query.set("limit", String(params.limit));
    if (params.offset !== undefined) query.set("offset", String(params.offset));
    const qs = query.toString();
    return requestJson<AuditListResponse>(
      `/api/v1/audits${qs ? `?${qs}` : ""}`,
      { signal }
    );
  },

  getAuditById(auditId: string, signal?: AbortSignal): Promise<AuditResponse> {
    return requestJson<AuditResponse>(
      `/api/v1/audits/${encodeURIComponent(auditId)}`,
      { signal }
    );
  },

  submitAsyncAudit(
    payload: CallAuditRequest,
    idempotencyKey?: string
  ): Promise<AuditJobResponse> {
    const headers: Record<string, string> = {};
    if (idempotencyKey && idempotencyKey.trim()) {
      headers["Idempotency-Key"] = idempotencyKey.trim();
    }
    return requestJson<AuditJobResponse>("/api/v1/audits/async", {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    });
  },

  getAuditJob(jobId: string, signal?: AbortSignal): Promise<AuditJobResponse> {
    return requestJson<AuditJobResponse>(
      `/api/v1/audits/jobs/${encodeURIComponent(jobId)}`,
      { signal }
    );
  },

  verifyInvariants(auditId?: string): Promise<InvariantVerifyResponse> {
    const payload = auditId && auditId.trim() ? { audit_id: auditId.trim() } : {};
    return requestJson<InvariantVerifyResponse>("/api/v1/invariants/verify", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  listInvariantResults(
    params: {
      invariant_name?: string;
      status?: "PASS" | "FAIL" | "";
      limit?: number;
      offset?: number;
    } = {},
    signal?: AbortSignal
  ): Promise<InvariantResultsListResponse> {
    const query = new URLSearchParams();
    if (params.invariant_name) query.set("invariant_name", params.invariant_name);
    if (params.status) query.set("status", params.status);
    if (params.limit !== undefined) query.set("limit", String(params.limit));
    if (params.offset !== undefined) query.set("offset", String(params.offset));
    const qs = query.toString();
    return requestJson<InvariantResultsListResponse>(
      `/api/v1/invariants/results${qs ? `?${qs}` : ""}`,
      { signal }
    );
  },

  getInvariantResultById(
    verificationId: string,
    signal?: AbortSignal
  ): Promise<InvariantResultItem> {
    return requestJson<InvariantResultItem>(
      `/api/v1/invariants/results/${encodeURIComponent(verificationId)}`,
      { signal }
    );
  },
};
