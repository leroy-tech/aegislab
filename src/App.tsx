/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import { EngineWorkspacePage } from './components/engines/EngineWorkspacePage';
import { AppShell } from './components/layout/AppShell';
import { CicdDevSecOpsPage } from './components/modules/CicdDevSecOpsPage';
import { ContractInspectorDrawer } from './components/modules/ContractInspectorDrawer';
import { EvidenceDrawer } from './components/modules/EvidenceDrawer';
import { GovernancePage } from './components/modules/GovernancePage';
import { IntegrationManagementPage } from './components/modules/IntegrationManagementPage';
import { ModuleWorkspacePage } from './components/modules/ModuleWorkspacePage';
import { RemediationPage } from './components/modules/RemediationPage';
import { ResearchLabPage } from './components/modules/ResearchLabPage';
import { SentinelInvestigationPage } from './components/modules/SentinelInvestigationPage';
import { SettingsAuditPage } from './components/modules/SettingsAuditPage';
import { UnifiedIntelligencePage } from './components/modules/UnifiedIntelligencePage';
import { OverviewPage } from './components/overview/OverviewPage';
import { AuthProvider, useAuth } from './context/AuthContext';
import { DEMO_ACTIVITY_ENTRIES, MODULE_BLUEPRINTS } from './data/demoData';
import { DEMO_FINDINGS } from './data/intelligenceDemo';
import { getNavItemById } from './data/navigation';
import { apiClient } from './services/api/client';
import {
  clearSessionAuditLog,
  loadPreferences,
  loadSessionAuditLog,
  savePreferences,
  saveSessionAuditLog,
} from './services/sessionStore';
import type {
  ActivityEntry,
  DataPreviewMode,
  EngineId,
  NormalizedFinding,
  OperatingMode,
  SessionAuditEntry,
  UiPreferences,
} from './types/domain';
import type { NavSectionId } from './types/navigation';
import { appendAuditEntry } from './utils/formatters';
import { buildRoutePath, parseRoute } from './utils/routing';

function AppContent() {
  const { sessionExpired, clearSessionExpired } = useAuth();
  const initialRoute = useMemo(() => parseRoute(window.location.pathname), []);
  const [preferences, setPreferences] = useState<UiPreferences>(() => loadPreferences());
  const [activeSection, setActiveSection] = useState<NavSectionId>(initialRoute.sectionId);
  const [activeEngineId, setActiveEngineId] = useState<Exclude<EngineId, 'native'> | null>(
    initialRoute.engineId,
  );
  const [previewMode, setPreviewMode] = useState<DataPreviewMode>(
    () => loadPreferences().defaultPreviewMode,
  );
  const [operatingMode, setOperatingMode] = useState<OperatingMode>(
    () => loadPreferences().defaultOperatingMode,
  );
  const [demoFindings, setDemoFindings] = useState<NormalizedFinding[]>(DEMO_FINDINGS);
  const [persistedFindings, setPersistedFindings] = useState<NormalizedFinding[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    initialRoute.findingId,
  );

  const [findingSyncError, setFindingSyncError] = useState<string | null>(null);

  const refreshFindings = useCallback(() => {
    apiClient
      .getFindings()
      .then((res) => {
        setPersistedFindings(res.findings);
      })
      .catch(() => {
        // Backend offline; persistedFindings stays unchanged honestly.
      });
  }, []);

  useEffect(() => {
    let active = true;
    apiClient
      .getFindings()
      .then((res) => {
        if (active) {
          setPersistedFindings(res.findings);
        }
      })
      .catch(() => {
        // Backend offline; persistedFindings remains empty honestly.
      });
    return () => {
      active = false;
    };
  }, []);
  const [auditEntries, setAuditEntries] = useState<SessionAuditEntry[]>(() => {
    const existing = loadSessionAuditLog();
    if (existing.length > 0) {
      return existing;
    }
    return appendAuditEntry([], {
      category: 'View Mode',
      action: 'Session initialized',
      details: 'AegisLab Unified Phase 1 workspace opened.',
    });
  });
  const [contractDrawerState, setContractDrawerState] = useState<{
    open: boolean;
    contractName: string | null;
  }>({ open: false, contractName: null });

  // Sync Tailwind v4 class-based dark mode on root document element
  useEffect(() => {
    const root = document.documentElement;
    if (preferences.theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    savePreferences(preferences);
  }, [preferences]);

  useEffect(() => {
    saveSessionAuditLog(auditEntries);
  }, [auditEntries]);

  // Listen to browser back/forward history navigation
  useEffect(() => {
    const onPopState = () => {
      const parsed = parseRoute(window.location.pathname);
      setActiveSection(parsed.sectionId);
      setActiveEngineId(parsed.engineId);
      setSelectedFindingId(parsed.findingId);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const recordAudit = useCallback(
    (entry: Omit<SessionAuditEntry, 'id' | 'timestamp'>) => {
      setAuditEntries((prev) => appendAuditEntry(prev, entry));
    },
    [],
  );

  const pushPath = useCallback((path: string) => {
    if (window.location.pathname !== path) {
      window.history.pushState(null, '', path);
    }
  }, []);

  const handleSelectSection = useCallback(
    (sectionId: NavSectionId) => {
      const target = getNavItemById(sectionId);
      setActiveEngineId(null);
      setSelectedFindingId(null);
      setActiveSection(sectionId);
      pushPath(buildRoutePath({ sectionId }));
      recordAudit({
        category: 'Navigation',
        action: `Opened ${target.label}`,
        details: `Navigated to ${buildRoutePath({ sectionId })}.`,
      });
      window.scrollTo({ top: 0, behavior: 'auto' });
    },
    [pushPath, recordAudit],
  );

  const handleSelectEngine = useCallback(
    (engineId: Exclude<EngineId, 'native'>) => {
      setActiveEngineId(engineId);
      setActiveSection('integration-management');
      setSelectedFindingId(null);
      setOperatingMode('individual');
      pushPath(buildRoutePath({ engineId }));
      recordAudit({
        category: 'Operating Mode',
        action: `Opened ${engineId} workspace`,
        details: `Switched to Individual Mode at /engines/${engineId}.`,
      });
      window.scrollTo({ top: 0, behavior: 'auto' });
    },
    [pushPath, recordAudit],
  );

  const handleUpdatePreferences = useCallback(
    (patch: Partial<UiPreferences>) => {
      setPreferences((prev) => ({ ...prev, ...patch }));
      if (patch.defaultPreviewMode) {
        setPreviewMode(patch.defaultPreviewMode);
      }
      if (patch.defaultOperatingMode) {
        setOperatingMode(patch.defaultOperatingMode);
      }
      const notes: string[] = [];
      if (patch.theme) notes.push(`theme=${patch.theme}`);
      if (patch.defaultPreviewMode) notes.push(`preview=${patch.defaultPreviewMode}`);
      if (patch.defaultOperatingMode) notes.push(`mode=${patch.defaultOperatingMode}`);
      if (typeof patch.compactSidebar === 'boolean') {
        notes.push(`sidebar=${patch.compactSidebar ? 'compact' : 'comfortable'}`);
      }
      if (notes.length > 0) {
        recordAudit({
          category: 'Preferences',
          action: 'Updated display preference',
          details: `Saved locally: ${notes.join(', ')}.`,
        });
      }
    },
    [recordAudit],
  );

  const handleToggleTheme = useCallback(() => {
    handleUpdatePreferences({ theme: preferences.theme === 'dark' ? 'light' : 'dark' });
  }, [handleUpdatePreferences, preferences.theme]);

  const handleChangePreviewMode = useCallback(
    (mode: DataPreviewMode) => {
      if (mode === previewMode) return;
      setPreviewMode(mode);
      recordAudit({
        category: 'View Mode',
        action: mode === 'demo' ? 'Switched to Demonstration Preview' : 'Switched to Empty State',
        details: 'Toggled display mode for placeholder workspace data.',
      });
    },
    [previewMode, recordAudit],
  );

  const handleChangeOperatingMode = useCallback(
    (mode: OperatingMode) => {
      if (mode === operatingMode) return;
      setOperatingMode(mode);
      recordAudit({
        category: 'Operating Mode',
        action: mode === 'unified' ? 'Switched to Unified Mode' : 'Switched to Individual Mode',
        details:
          mode === 'unified'
            ? 'Cross-engine orchestration and correlation enabled.'
            : 'Dedicated per-engine workspaces revealed in sidebar.',
      });
      if (mode === 'unified' && activeEngineId) {
        setActiveEngineId(null);
        setActiveSection('unified-intelligence-core');
        pushPath(buildRoutePath({ sectionId: 'unified-intelligence-core' }));
      }
    },
    [activeEngineId, operatingMode, pushPath, recordAudit],
  );

  const handleInspectFinding = useCallback(
    (finding: NormalizedFinding) => {
      setSelectedFindingId(finding.id);
      pushPath(buildRoutePath({ findingId: finding.id }));
    },
    [pushPath],
  );

  const handleCloseFinding = useCallback(() => {
    setSelectedFindingId(null);
    pushPath(buildRoutePath({ sectionId: activeSection, engineId: activeEngineId }));
  }, [activeEngineId, activeSection, pushPath]);

  const handleUpdateFindingStatus = useCallback(
    (findingId: string, status: NormalizedFinding['status']) => {
      setFindingSyncError(null);
      const previousPersisted = persistedFindings.find((item) => item.id === findingId);
      const isPersisted = Boolean(previousPersisted);
      if (isPersisted && previousPersisted) {
        setPersistedFindings((prev) =>
          prev.map((item) => (item.id === findingId ? { ...item, status } : item)),
        );
        apiClient
          .updateFindingStatus(findingId, status)
          .then((res) => {
            setPersistedFindings((prev) =>
              prev.map((item) => (item.id === findingId ? res.finding : item)),
            );
          })
          .catch((err) => {
            // Roll back optimistic status change when backend persistence fails.
            setPersistedFindings((prev) =>
              prev.map((item) => (item.id === findingId ? previousPersisted : item)),
            );
            setFindingSyncError(
              err instanceof Error
                ? `Failed to save triage status for ${findingId}: ${err.message}. Reverted to ${previousPersisted.status}.`
                : `Failed to save triage status for ${findingId}. Reverted to ${previousPersisted.status}.`,
            );
          });
      } else {
        setDemoFindings((prev) =>
          prev.map((item) => (item.id === findingId ? { ...item, status } : item)),
        );
      }
      recordAudit({
        category: 'View Mode',
        action: `Updated ${isPersisted ? 'persisted' : 'demo'} finding ${findingId}`,
        details: `Set triage status to ${status}.`,
      });
    },
    [persistedFindings, recordAudit],
  );

  const activeFindings = useMemo(
    () => (previewMode === 'demo' ? [...persistedFindings, ...demoFindings] : persistedFindings),
    [demoFindings, persistedFindings, previewMode],
  );

  const selectedFinding = useMemo(
    () =>
      persistedFindings.find((item) => item.id === selectedFindingId) ??
      demoFindings.find((item) => item.id === selectedFindingId) ??
      null,
    [demoFindings, persistedFindings, selectedFindingId],
  );

  const combinedActivity = useMemo<ActivityEntry[]>(() => {
    const localSessionItems: ActivityEntry[] = auditEntries.slice(0, 6).map((entry) => ({
      id: entry.id,
      timestamp: entry.timestamp,
      title: entry.action,
      detail: entry.details,
      category: 'session',
      origin: 'local_session',
      actor: 'Local Browser Session',
      targetSection: 'settings-audit-logs',
    }));

    if (previewMode === 'empty') {
      return localSessionItems;
    }

    return [...localSessionItems, ...DEMO_ACTIVITY_ENTRIES];
  }, [auditEntries, previewMode]);

  const renderActivePage = () => {
    if (activeEngineId) {
      return (
        <EngineWorkspacePage
          engineId={activeEngineId}
          findings={activeFindings}
          onBack={() => handleSelectSection('integration-management')}
          onSelectEngine={handleSelectEngine}
          onInspectFinding={handleInspectFinding}
        />
      );
    }

    if (activeSection === 'overview') {
      return (
        <OverviewPage
          previewMode={previewMode}
          operatingMode={operatingMode}
          onChangePreviewMode={handleChangePreviewMode}
          onChangeOperatingMode={handleChangeOperatingMode}
          activityEntries={combinedActivity}
          onNavigate={handleSelectSection}
          onSelectEngine={handleSelectEngine}
          onInspectContract={(name) => setContractDrawerState({ open: true, contractName: name })}
        />
      );
    }

    if (activeSection === 'unified-intelligence-core') {
      return (
        <UnifiedIntelligencePage
          previewMode={previewMode}
          operatingMode={operatingMode}
          findings={activeFindings}
          onInspectFinding={handleInspectFinding}
          onInspectFindingById={(findingId) => {
            setSelectedFindingId(findingId);
            pushPath(buildRoutePath({ findingId }));
          }}
          onOpenRemediation={() => handleSelectSection('remediation')}
          onNavigateSection={handleSelectSection}
          onOpenEngineWorkspace={handleSelectEngine}
          onJobsSettled={refreshFindings}
        />
      );
    }

    if (activeSection === 'remediation') {
      return (
        <RemediationPage
          onFindingsChanged={refreshFindings}
          onInspectFinding={handleInspectFinding}
        />
      );
    }

    if (activeSection === 'cicd-devsecops') {
      return <CicdDevSecOpsPage />;
    }

    if (activeSection === 'sentinel-investigation') {
      return (
        <SentinelInvestigationPage
          onInspectFindingById={(findingId) => {
            setSelectedFindingId(findingId);
            pushPath(buildRoutePath({ findingId }));
          }}
        />
      );
    }

    if (activeSection === 'research-lab') {
      return <ResearchLabPage />;
    }

    if (activeSection === 'governance') {
      return (
        <GovernancePage
          onInspectFindingById={(findingId) => {
            setSelectedFindingId(findingId);
            pushPath(buildRoutePath({ findingId }));
          }}
        />
      );
    }

    if (activeSection === 'integration-management') {
      return (
        <IntegrationManagementPage
          onInspectContract={(name) => setContractDrawerState({ open: true, contractName: name })}
          onSelectEngine={handleSelectEngine}
        />
      );
    }

    if (activeSection === 'settings-audit-logs') {
      return (
        <SettingsAuditPage
          preferences={preferences}
          onUpdatePreferences={handleUpdatePreferences}
          auditEntries={auditEntries}
          onClearAuditLog={() => {
            clearSessionAuditLog();
            setAuditEntries([]);
          }}
          onRecordExport={(format, rowCount) =>
            recordAudit({
              category: 'Export',
              action: `Exported session audit log (${format})`,
              details: `Downloaded ${rowCount} client-side audit entries.`,
            })
          }
        />
      );
    }

    const blueprint = MODULE_BLUEPRINTS[activeSection];
    return (
      <ModuleWorkspacePage
        blueprint={blueprint}
        previewMode={previewMode}
        onChangePreviewMode={handleChangePreviewMode}
        onInspectContract={(name) => setContractDrawerState({ open: true, contractName: name })}
      />
    );
  };

  return (
    <AppShell
      activeSection={activeSection}
      activeEngineId={activeEngineId}
      operatingMode={operatingMode}
      onSelectSection={handleSelectSection}
      onSelectEngine={handleSelectEngine}
      theme={preferences.theme}
      onToggleTheme={handleToggleTheme}
      compactSidebar={preferences.compactSidebar}
      onInspectArchitecture={() =>
        setContractDrawerState({ open: true, contractName: 'PythonSecurityEngineContract' })
      }
    >
      {sessionExpired ? (
        <div
          role="alert"
          className="mb-4 px-4 py-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 text-xs text-[var(--ink)] flex items-center justify-between gap-3"
        >
          <span>Your session expired or was revoked. Sign in again under Settings and Audit Logs.</span>
          <button
            type="button"
            onClick={clearSessionExpired}
            className="underline cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      ) : null}
      {findingSyncError ? (
        <div
          role="alert"
          className="mb-4 px-4 py-2.5 rounded-md border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)] flex items-center justify-between gap-3"
        >
          <span>{findingSyncError}</span>
          <button
            type="button"
            onClick={() => setFindingSyncError(null)}
            className="underline cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      ) : null}
      {renderActivePage()}
      <EvidenceDrawer
        finding={selectedFinding}
        onClose={handleCloseFinding}
        onUpdateStatus={handleUpdateFindingStatus}
        onFindingMutated={(updated) => {
          setPersistedFindings((prev) => {
            const exists = prev.some((item) => item.id === updated.id);
            return exists
              ? prev.map((item) => (item.id === updated.id ? updated : item))
              : [updated, ...prev];
          });
        }}
        onOpenRemediation={() => {
          setSelectedFindingId(null);
          handleSelectSection('remediation');
        }}
      />
      <ContractInspectorDrawer
        open={contractDrawerState.open}
        contractName={contractDrawerState.contractName}
        onClose={() => setContractDrawerState({ open: false, contractName: null })}
      />
    </AppShell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <AppContent />
    </AuthProvider>
  );
}
