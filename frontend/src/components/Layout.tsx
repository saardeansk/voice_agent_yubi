import { useState, type ReactNode } from "react";
import type { HealthResponse } from "../types/api";

export type NavPage =
  | "overview"
  | "audit-submit"
  | "audit-history"
  | "async-jobs"
  | "invariants";

interface LayoutProps {
  activePage: NavPage;
  onNavigate: (page: NavPage) => void;
  health: HealthResponse | null;
  healthError: string | null;
  children: ReactNode;
}

const NAV_ITEMS: Array<{ id: NavPage; label: string; subtitle: string }> = [
  { id: "overview", label: "Dashboard Overview", subtitle: "Metrics & queue" },
  { id: "audit-submit", label: "Transcript Audit", subtitle: "Sync evaluation" },
  { id: "audit-history", label: "Audit History", subtitle: "Search & details" },
  { id: "async-jobs", label: "Async Audit Jobs", subtitle: "Queue & polling" },
  { id: "invariants", label: "Invariant Checks", subtitle: "Safety guarantees" },
];

export function Layout({
  activePage,
  onNavigate,
  health,
  healthError,
  children,
}: LayoutProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  function handleSelect(page: NavPage) {
    onNavigate(page);
    setMobileMenuOpen(false);
  }

  return (
    <div className="app-shell">
      <header className="mobile-header">
        <div className="brand-block">
          <span className="brand-dot" aria-hidden="true" />
          <strong>VoiceGuard AI</strong>
        </div>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={() => setMobileMenuOpen((v) => !v)}
          aria-expanded={mobileMenuOpen}
          aria-label="Toggle navigation menu"
        >
          {mobileMenuOpen ? "Close" : "Menu"}
        </button>
      </header>

      <aside className={`sidebar ${mobileMenuOpen ? "sidebar-open" : ""}`}>
        <div className="sidebar-brand">
          <div className="brand-title-row">
            <span className="brand-dot" aria-hidden="true" />
            <span className="brand-name">VoiceGuard AI</span>
          </div>
          <p className="brand-sub">Safety & Invariant Verification</p>
        </div>

        <nav className="sidebar-nav" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const isActive = item.id === activePage;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelect(item.id)}
                className={`nav-item ${isActive ? "nav-item-active" : ""}`}
                aria-current={isActive ? "page" : undefined}
              >
                <span className="nav-label">{item.label}</span>
                <span className="nav-sub">{item.subtitle}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="health-pill">
            <span
              className={`status-indicator ${
                health?.status === "healthy"
                  ? "status-ok"
                  : healthError
                    ? "status-err"
                    : "status-warn"
              }`}
              aria-hidden="true"
            />
            <div>
              <div className="health-title">
                {health
                  ? `API: ${health.status.toUpperCase()}`
                  : healthError
                    ? "API: UNREACHABLE"
                    : "API: CHECKING..."}
              </div>
              {health && (
                <div className="muted mono health-meta">
                  SQLite {health.database.journal_mode.toUpperCase()} | v
                  {health.version}
                </div>
              )}
            </div>
          </div>
        </div>
      </aside>

      <main className="main-content">{children}</main>
    </div>
  );
}
