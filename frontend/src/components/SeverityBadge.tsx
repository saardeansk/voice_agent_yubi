import type { JobStatus, SeverityLevel } from "../types/api";

export function SeverityBadge({ severity }: { severity: SeverityLevel }) {
  return (
    <span className={`badge badge-severity-${severity.toLowerCase()}`}>
      {severity}
    </span>
  );
}

export function JobStatusBadge({ status }: { status: JobStatus }) {
  return (
    <span className={`badge badge-job-${status.toLowerCase()}`}>{status}</span>
  );
}

export function InvariantStatusBadge({ status }: { status: "PASS" | "FAIL" }) {
  return (
    <span
      className={`badge ${
        status === "PASS" ? "badge-pass" : "badge-fail"
      }`}
    >
      {status}
    </span>
  );
}
