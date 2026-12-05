import { useEffect, useState } from "react";
import { Layout, type NavPage } from "./components/Layout";
import { AuditHistoryPage } from "./pages/AuditHistoryPage";
import { AuditSubmitPage } from "./pages/AuditSubmitPage";
import { AsyncAuditPage } from "./pages/AsyncAuditPage";
import { InvariantsPage } from "./pages/InvariantsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { apiClient, ApiError } from "./services/apiClient";
import type { HealthResponse } from "./types/api";

export function App() {
  const [activePage, setActivePage] = useState<NavPage>("overview");
  const [inspectAuditId, setInspectAuditId] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    apiClient
      .getHealth(controller.signal)
      .then((res) => {
        setHealth(res);
        setHealthError(null);
      })
      .catch((err) => {
        if (err instanceof ApiError && err.message === "Request cancelled.") return;
        setHealthError(err instanceof Error ? err.message : "Backend offline");
      });
    return () => controller.abort();
  }, []);

  function handleInspectAudit(auditId: string) {
    setInspectAuditId(auditId);
    setActivePage("audit-history");
  }

  return (
    <Layout
      activePage={activePage}
      onNavigate={setActivePage}
      health={health}
      healthError={healthError}
    >
      {activePage === "overview" && (
        <OverviewPage onSelectAudit={handleInspectAudit} />
      )}
      {activePage === "audit-submit" && <AuditSubmitPage />}
      {activePage === "audit-history" && (
        <AuditHistoryPage
          initialAuditId={inspectAuditId}
          onClearInitialAudit={() => setInspectAuditId(null)}
        />
      )}
      {activePage === "async-jobs" && (
        <AsyncAuditPage onInspectAudit={handleInspectAudit} />
      )}
      {activePage === "invariants" && <InvariantsPage />}
    </Layout>
  );
}

export default App;
