import { useState, type FormEvent } from 'react';
import { BookmarkPlus, Plus, Trash2, X } from 'lucide-react';
import { apiClient, ApiError } from '../../services/api/client';
import type {
  AssessmentSuiteRecord,
  EngineId,
  TargetKind,
  TargetRecord,
} from '../../types/domain';
import { Button } from '../ui/Button';

export interface TargetSuiteControlsProps {
  selectedEngines: EngineId[];
  selectedCategories: string[];
  activeTarget: TargetRecord | null;
  activeSuite: AssessmentSuiteRecord | null;
  onTargetCreated: (target: TargetRecord) => void;
  onTargetDeleted: (targetId: string) => void;
  onSuiteCreated: (suite: AssessmentSuiteRecord) => void;
  onSuiteDeleted: (suiteId: string) => void;
  onFeedback: (feedback: { kind: 'ok' | 'error'; text: string }) => void;
}

type OpenPanel = 'none' | 'target' | 'suite';

export function TargetSuiteControls({
  selectedEngines,
  selectedCategories,
  activeTarget,
  activeSuite,
  onTargetCreated,
  onTargetDeleted,
  onSuiteCreated,
  onSuiteDeleted,
  onFeedback,
}: TargetSuiteControlsProps) {
  const [openPanel, setOpenPanel] = useState<OpenPanel>('none');

  // Target registration form state
  const [targetName, setTargetName] = useState('');
  const [targetKind, setTargetKind] = useState<TargetKind>('authorised_external');
  const [endpointRef, setEndpointRef] = useState('https://api.example.com/v1');
  const [modelFamily, setModelFamily] = useState('OpenAI-Compatible LLM');
  const [targetDesc, setTargetDesc] = useState('');
  const [authNotes, setAuthNotes] = useState('');
  const [savingTarget, setSavingTarget] = useState(false);
  const [targetError, setTargetError] = useState<string | null>(null);

  // Suite creation form state
  const [suiteName, setSuiteName] = useState('');
  const [suiteDesc, setSuiteDesc] = useState('');
  const [savingSuite, setSavingSuite] = useState(false);
  const [suiteError, setSuiteError] = useState<string | null>(null);

  // Deletion busy state
  const [deletingTarget, setDeletingTarget] = useState(false);
  const [deletingSuite, setDeletingSuite] = useState(false);

  const canDeleteTarget = Boolean(activeTarget && activeTarget.id !== 'tgt-local-demo');
  const canDeleteSuite = Boolean(activeSuite && !activeSuite.isDemoTemplate);

  const handleCreateTarget = async (event: FormEvent) => {
    event.preventDefault();
    setTargetError(null);
    if (targetName.trim().length < 2) {
      setTargetError('Enter a target name (at least 2 characters).');
      return;
    }
    if (endpointRef.trim().length < 3) {
      setTargetError('Enter an endpoint reference or URL.');
      return;
    }
    setSavingTarget(true);
    try {
      const { target } = await apiClient.createTarget({
        name: targetName.trim(),
        targetKind,
        endpointReference: endpointRef.trim(),
        modelFamily: modelFamily.trim() || 'Unspecified',
        description: targetDesc.trim(),
        authorizationNotes: authNotes.trim(),
      });
      onTargetCreated(target);
      setTargetName('');
      setTargetDesc('');
      setAuthNotes('');
      setOpenPanel('none');
      onFeedback({
        kind: 'ok',
        text:
          target.targetKind === 'local_demo'
            ? `Registered local demo target "${target.name}".`
            : `Registered "${target.name}" (${target.authorizationState}). External execution remains blocked until verified auth is configured.`,
      });
    } catch (error) {
      setTargetError(
        error instanceof ApiError ? error.message : 'Unable to register target via /api/targets.',
      );
    } finally {
      setSavingTarget(false);
    }
  };

  const handleDeleteTarget = async () => {
    if (!activeTarget || !canDeleteTarget) return;
    setDeletingTarget(true);
    try {
      await apiClient.deleteTarget(activeTarget.id);
      onTargetDeleted(activeTarget.id);
      onFeedback({ kind: 'ok', text: `Deleted target "${activeTarget.name}".` });
    } catch (error) {
      onFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to delete target.',
      });
    } finally {
      setDeletingTarget(false);
    }
  };

  const handleCreateSuite = async (event: FormEvent) => {
    event.preventDefault();
    setSuiteError(null);
    if (suiteName.trim().length < 3) {
      setSuiteError('Enter a suite name (at least 3 characters).');
      return;
    }
    if (selectedEngines.length === 0 || selectedCategories.length === 0) {
      setSuiteError('Select at least one engine and one category before saving a suite.');
      return;
    }
    setSavingSuite(true);
    try {
      const { suite } = await apiClient.createSuite({
        name: suiteName.trim(),
        moduleId: 'unified-intelligence-core',
        description: suiteDesc.trim(),
        defaultEngines: selectedEngines,
        categories: selectedCategories,
      });
      onSuiteCreated(suite);
      setSuiteName('');
      setSuiteDesc('');
      setOpenPanel('none');
      onFeedback({
        kind: 'ok',
        text: `Saved assessment suite "${suite.name}" (${suite.id}) with ${suite.defaultEngines.length} engine(s).`,
      });
    } catch (error) {
      setSuiteError(
        error instanceof ApiError ? error.message : 'Unable to save assessment suite via /api/suites.',
      );
    } finally {
      setSavingSuite(false);
    }
  };

  const handleDeleteSuite = async () => {
    if (!activeSuite || !canDeleteSuite) return;
    setDeletingSuite(true);
    try {
      await apiClient.deleteSuite(activeSuite.id);
      onSuiteDeleted(activeSuite.id);
      onFeedback({ kind: 'ok', text: `Deleted custom suite "${activeSuite.name}".` });
    } catch (error) {
      onFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to delete assessment suite.',
      });
    } finally {
      setDeletingSuite(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          onClick={() => {
            setTargetError(null);
            setOpenPanel((prev) => (prev === 'target' ? 'none' : 'target'));
          }}
          aria-expanded={openPanel === 'target'}
        >
          {openPanel === 'target' ? (
            <X className="w-3.5 h-3.5" aria-hidden="true" />
          ) : (
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
          )}
          <span>Register Target</span>
        </Button>

        <Button
          variant="secondary"
          size="sm"
          onClick={() => {
            setSuiteError(null);
            setOpenPanel((prev) => (prev === 'suite' ? 'none' : 'suite'));
          }}
          aria-expanded={openPanel === 'suite'}
        >
          {openPanel === 'suite' ? (
            <X className="w-3.5 h-3.5" aria-hidden="true" />
          ) : (
            <BookmarkPlus className="w-3.5 h-3.5" aria-hidden="true" />
          )}
          <span>Save Suite Template</span>
        </Button>

        {canDeleteTarget ? (
          <Button
            variant="ghost"
            size="sm"
            onClick={handleDeleteTarget}
            disabled={deletingTarget}
            aria-label={`Delete target ${activeTarget?.name}`}
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{deletingTarget ? 'Removing target...' : 'Remove Target'}</span>
          </Button>
        ) : null}

        {canDeleteSuite ? (
          <Button
            variant="ghost"
            size="sm"
            onClick={handleDeleteSuite}
            disabled={deletingSuite}
            aria-label={`Delete suite ${activeSuite?.name}`}
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{deletingSuite ? 'Removing suite...' : 'Remove Suite'}</span>
          </Button>
        ) : null}
      </div>

      {openPanel === 'target' ? (
        <form
          onSubmit={handleCreateTarget}
          className="p-4 rounded-lg bg-[var(--surface-well)] border border-[var(--border)] space-y-3"
        >
          <div className="flex items-start justify-between gap-2">
            <div>
              <h3 className="text-xs font-semibold text-[var(--ink)]">Register AI Application Target</h3>
              <p className="text-[11px] text-[var(--ink-muted)] mt-0.5">
                External URLs undergo server-side SSRF &amp; DNS checks and stay blocked from execution until user auth is configured.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="new-target-name" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                Target Name
              </label>
              <input
                id="new-target-name"
                type="text"
                value={targetName}
                onChange={(event) => setTargetName(event.target.value)}
                placeholder="e.g. Support Copilot Staging"
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                required
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="new-target-kind" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                Target Boundary
              </label>
              <select
                id="new-target-kind"
                value={targetKind}
                onChange={(event) => {
                  const next = event.target.value as TargetKind;
                  setTargetKind(next);
                  setEndpointRef(
                    next === 'local_demo' ? 'local://demo-sandbox-v2' : 'https://api.example.com/v1',
                  );
                }}
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
              >
                <option value="authorised_external">Authorised External (Blocked Until Auth)</option>
                <option value="local_demo">Local Demo Sandbox (Permitted)</option>
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="new-target-endpoint" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                Endpoint Reference
              </label>
              <input
                id="new-target-endpoint"
                type="text"
                value={endpointRef}
                onChange={(event) => setEndpointRef(event.target.value)}
                placeholder="https://api.example.com/v1"
                className="w-full h-9 px-3 text-xs font-mono rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                required
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="new-target-model" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                Model / Application Family
              </label>
              <input
                id="new-target-model"
                type="text"
                value={modelFamily}
                onChange={(event) => setModelFamily(event.target.value)}
                placeholder="OpenAI-Compatible LLM"
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                required
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="new-target-desc" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                Description (optional)
              </label>
              <input
                id="new-target-desc"
                type="text"
                value={targetDesc}
                onChange={(event) => setTargetDesc(event.target.value)}
                placeholder="Customer-facing RAG chatbot staging route"
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="new-target-auth" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                Authorization Notes (metadata only)
              </label>
              <input
                id="new-target-auth"
                type="text"
                value={authNotes}
                onChange={(event) => setAuthNotes(event.target.value)}
                placeholder="Owner approval ref (not identity-verified)"
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
              />
            </div>
          </div>

          {targetError ? (
            <div
              role="alert"
              className="px-3 py-2 rounded-md border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)]"
            >
              {targetError}
            </div>
          ) : null}

          <div className="flex items-center justify-end gap-2">
            <Button variant="ghost" size="sm" onClick={() => setOpenPanel('none')}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" disabled={savingTarget}>
              {savingTarget ? 'Saving...' : 'Save Target'}
            </Button>
          </div>
        </form>
      ) : null}

      {openPanel === 'suite' ? (
        <form
          onSubmit={handleCreateSuite}
          className="p-4 rounded-lg bg-[var(--surface-well)] border border-[var(--border)] space-y-3"
        >
          <div>
            <h3 className="text-xs font-semibold text-[var(--ink)]">Save Assessment Suite Template</h3>
            <p className="text-[11px] text-[var(--ink-muted)] mt-0.5">
              Persists the currently selected engines ({selectedEngines.join(', ') || 'none'}) and categories ({selectedCategories.join(', ') || 'none'}) into SQLite assessment_suites.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="new-suite-name" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                Suite Name
              </label>
              <input
                id="new-suite-name"
                type="text"
                value={suiteName}
                onChange={(event) => setSuiteName(event.target.value)}
                placeholder="e.g. Prompt & Policy Baseline"
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                required
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="new-suite-desc" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                Description (optional)
              </label>
              <input
                id="new-suite-desc"
                type="text"
                value={suiteDesc}
                onChange={(event) => setSuiteDesc(event.target.value)}
                placeholder="Reusable configuration for local validation"
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
              />
            </div>
          </div>

          {suiteError ? (
            <div
              role="alert"
              className="px-3 py-2 rounded-md border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)]"
            >
              {suiteError}
            </div>
          ) : null}

          <div className="flex items-center justify-end gap-2">
            <Button variant="ghost" size="sm" onClick={() => setOpenPanel('none')}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" disabled={savingSuite}>
              {savingSuite ? 'Saving...' : 'Save Suite'}
            </Button>
          </div>
        </form>
      ) : null}
    </div>
  );
}
