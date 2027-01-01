import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { ArrowUpRight, Check, Copy, Plus, ShieldAlert } from 'lucide-react';
import { apiClient, ApiError } from '../../services/api/client';
import type {
  FindingStatus,
  NormalizedFinding,
  RemediationPriority,
} from '../../types/domain';
import {
  ALLOWED_FINDING_TRANSITIONS,
  FINDING_STATUS_LABELS,
  REMEDIATION_STATUS_LABELS,
} from '../../utils/triageLifecycle';
import { formatShortTime } from '../../utils/formatters';
import {
  formatExecutionModeLabel,
  formatFindingProvenanceSubtitle,
  isSyntheticFinding,
} from '../../utils/provenance';
import { Button } from '../ui/Button';
import { Drawer } from '../ui/Drawer';
import { SeverityText } from '../ui/StatusLabel';

export interface EvidenceDrawerProps {
  finding: NormalizedFinding | null;
  onClose: () => void;
  onUpdateStatus?: (findingId: string, status: FindingStatus) => void;
  onFindingMutated?: (updated: NormalizedFinding) => void;
  onOpenRemediation?: () => void;
}

export function EvidenceDrawer({
  finding,
  onClose,
  onUpdateStatus,
  onFindingMutated,
  onOpenRemediation,
}: EvidenceDrawerProps) {
  const [copied, setCopied] = useState(false);
  const [detail, setDetail] = useState<NormalizedFinding | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [noteText, setNoteText] = useState('');
  const [savingNote, setSavingNote] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  // Quick remediation creation state
  const [showRemForm, setShowRemForm] = useState(false);
  const [remOwner, setRemOwner] = useState('AppSec Lead');
  const [remPriority, setRemPriority] = useState<RemediationPriority>('high');
  const [remDueDate, setRemDueDate] = useState('');
  const [remNotes, setRemNotes] = useState('');
  const [savingRem, setSavingRem] = useState(false);

  const isPersisted = Boolean(finding && finding.provenance !== 'demonstration');

  const fetchDetail = useCallback(async (findingId: string) => {
    setLoadingDetail(true);
    setActionError(null);
    try {
      const res = await apiClient.getFinding(findingId);
      setDetail(res.finding);
    } catch {
      // Non-blocking: fall back to parent finding summary if detail fetch fails.
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    setActionError(null);
    setActionSuccess(null);
    setNoteText('');
    setShowRemForm(false);
    setRemNotes('');
    setRemDueDate('');
    if (!finding) {
      setDetail(null);
      return;
    }
    setRemPriority(
      finding.severity === 'critical' || finding.severity === 'high' || finding.severity === 'medium'
        ? finding.severity
        : 'low',
    );
    if (finding.provenance !== 'demonstration') {
      void fetchDetail(finding.id);
    } else {
      setDetail(null);
    }
  }, [finding, fetchDetail]);

  if (!finding) {
    return null;
  }

  const active = detail && detail.id === finding.id ? detail : finding;
  const allowedNext = ALLOWED_FINDING_TRANSITIONS[active.status] ?? [];
  const statusOptions: FindingStatus[] = Array.from(new Set([active.status, ...allowedNext]));

  const handleCopyJson = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(active, null, 2));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard blocked in restricted frame.
    }
  };

  const handleStatusChange = async (nextStatus: FindingStatus) => {
    setActionError(null);
    setActionSuccess(null);
    if (!isPersisted) {
      onUpdateStatus?.(active.id, nextStatus);
      return;
    }
    try {
      const res = await apiClient.updateFindingStatus(active.id, nextStatus);
      setDetail(res.finding);
      onFindingMutated?.(res.finding);
      setActionSuccess(`Triage status updated to ${FINDING_STATUS_LABELS[nextStatus]}.`);
    } catch (error) {
      setActionError(
        error instanceof ApiError
          ? error.message
          : 'Unable to update triage status via /api/findings.',
      );
    }
  };

  const handleAddNote = async (event: FormEvent) => {
    event.preventDefault();
    if (!isPersisted || noteText.trim().length < 3) {
      setActionError('Enter an investigation note (at least 3 characters).');
      return;
    }
    setSavingNote(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const res = await apiClient.addFindingNote(active.id, noteText.trim());
      setDetail(res.finding);
      onFindingMutated?.(res.finding);
      setNoteText('');
      setActionSuccess('Investigation note appended to immutable audit history.');
    } catch (error) {
      setActionError(
        error instanceof ApiError ? error.message : 'Unable to save investigation note.',
      );
    } finally {
      setSavingNote(false);
    }
  };

  const handleCreateRemediation = async (event: FormEvent) => {
    event.preventDefault();
    if (!isPersisted) return;
    setSavingRem(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const { remediation } = await apiClient.createRemediation({
        findingId: active.id,
        owner: remOwner.trim() || 'AppSec Lead',
        priority: remPriority,
        dueDate: remDueDate ? remDueDate : null,
        mitigationNotes: remNotes.trim() || active.remediationSummary,
      });
      await fetchDetail(active.id);
      const refreshed = await apiClient.getFinding(active.id);
      onFindingMutated?.(refreshed.finding);
      setShowRemForm(false);
      setRemNotes('');
      setRemDueDate('');
      setActionSuccess(
        `Created remediation ${remediation.id}. Finding moved to In Remediation (never auto-resolved).`,
      );
    } catch (error) {
      setActionError(
        error instanceof ApiError ? error.message : 'Unable to create remediation item.',
      );
    } finally {
      setSavingRem(false);
    }
  };

  return (
    <Drawer
      open={Boolean(finding)}
      onClose={onClose}
      title={active.title}
      subtitle={`${active.id} · ${formatFindingProvenanceSubtitle(active)} · Engine: ${active.engineId}`}
    >
      <div className="space-y-6">
        <div className="grid grid-cols-2 gap-4 pb-4 border-b border-[var(--border-subtle)] text-xs">
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Severity</div>
            <SeverityText severity={active.severity} />
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Domain / Category</div>
            <div className="text-[var(--ink)] font-medium">{active.domain}</div>
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Affected Target</div>
            <div className="text-[var(--ink)] font-medium">
              {active.targetName ?? active.targetId}
            </div>
            {active.targetKind ? (
              <div className="font-mono text-[11px] text-[var(--ink-muted)]">{active.targetKind}</div>
            ) : null}
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Associated Assessment</div>
            <div className="font-mono text-[var(--ink-secondary)] break-all">{active.jobId}</div>
            {active.jobState ? (
              <div className="text-[11px] text-[var(--ink-muted)] capitalize">
                {active.jobState}
                {active.suiteId ? ` · ${active.suiteId}` : ''}
              </div>
            ) : null}
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Finding Kind</div>
            <div className="text-[var(--ink)] font-medium">
              {active.findingKind ? active.findingKind.replace(/_/g, ' ') : 'Unclassified'}
            </div>
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Execution Mode</div>
            <div className="font-mono text-[var(--ink-secondary)]">
              {active.provenance === 'demonstration'
                ? 'demonstration'
                : formatExecutionModeLabel(active.executionMode)}
            </div>
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Engine Version</div>
            <div className="font-mono text-[var(--ink-secondary)]">{active.engineVersion ?? '—'}</div>
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Confidence</div>
            <div className="font-mono text-[var(--ink-secondary)]">{active.confidenceLabel ?? '—'}</div>
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Source Category / Severity</div>
            <div className="font-mono text-[var(--ink-secondary)]">
              {active.originalCategory || active.originalSeverity
                ? `${active.originalCategory ?? '—'} / ${active.originalSeverity ?? '—'}`
                : '—'}
            </div>
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Recorded</div>
            <div className="font-mono text-[var(--ink-secondary)]">{formatShortTime(active.createdAt)}</div>
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Fingerprint</div>
            <div className="font-mono text-[var(--ink-secondary)] break-all">{active.fingerprint}</div>
          </div>
          <div>
            <div className="text-[var(--ink-muted)] mb-1">Raw Output SHA-256</div>
            <div className="font-mono text-[var(--ink-secondary)] break-all">
              {active.rawOutputSha256 ?? '—'}
            </div>
          </div>
        </div>

        {isSyntheticFinding(active) ? (
          <div className="px-3 py-2 rounded-md border border-amber-500/30 bg-amber-500/10 text-[11px] text-[var(--ink-secondary)] leading-relaxed">
            <strong className="text-amber-300">Offline Synthetic Fixture:</strong>{' '}
            Generated by the local native test engine against a bundled synthetic demo target.
            This record is persisted in SQLite for triage, remediation, and regression testing,
            and does <strong>not</strong> represent an external live model assessment.
          </div>
        ) : null}

        {actionError ? (
          <div
            role="alert"
            className="px-3 py-2.5 rounded-md border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)] flex items-start gap-2"
          >
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{actionError}</span>
          </div>
        ) : null}

        {actionSuccess ? (
          <div
            role="status"
            className="px-3 py-2 rounded-md border border-[var(--border)] bg-[var(--surface-well)] text-xs text-[var(--ink-secondary)]"
          >
            {actionSuccess}
          </div>
        ) : null}

        <div className="space-y-2">
          <h3 className="text-xs font-semibold text-[var(--ink)]">Description</h3>
          <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">{active.description}</p>
        </div>

        {active.evidenceExcerpt ? (
          <div className="space-y-2">
            <h3 className="text-xs font-semibold text-[var(--ink)]">Provenance Excerpt (Redacted)</h3>
            <pre className="p-3 rounded-md border border-[var(--border)] bg-[var(--surface-well)] text-xs font-mono text-[var(--ink-secondary)] overflow-x-auto whitespace-pre-wrap leading-relaxed">
              <code>{active.evidenceExcerpt}</code>
            </pre>
          </div>
        ) : null}

        <div className="space-y-2">
          <label htmlFor="finding-status-select" className="text-xs font-semibold text-[var(--ink)] block">
            Triage Status
          </label>
          <select
            id="finding-status-select"
            value={active.status}
            onChange={(event) => void handleStatusChange(event.target.value as FindingStatus)}
            className="h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] w-full sm:w-64"
          >
            {statusOptions.map((status) => (
              <option key={status} value={status}>
                {FINDING_STATUS_LABELS[status]}
              </option>
            ))}
          </select>
          <p className="text-[11px] text-[var(--ink-muted)] leading-relaxed">
            {isPersisted
              ? 'Only valid lifecycle transitions are offered. Moving to Resolved requires a completed, verified live retest assessment.'
              : 'Demonstration fixture — status change applies locally for preview only and is not persisted to SQLite.'}
          </p>
        </div>

        <div className="space-y-2">
          <h3 className="text-xs font-semibold text-[var(--ink)]">Remediation Guidance</h3>
          <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">
            {active.remediationSummary}
          </p>
        </div>

        {isPersisted ? (
          <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-[var(--ink)]">
                Linked Remediations ({active.remediations?.length ?? active.remediationCount ?? 0})
              </h3>
              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setShowRemForm((prev) => !prev)}
                >
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{showRemForm ? 'Cancel' : 'Create Remediation'}</span>
                </Button>
                {onOpenRemediation ? (
                  <Button variant="ghost" size="sm" onClick={onOpenRemediation}>
                    <span>Open Queue</span>
                    <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                  </Button>
                ) : null}
              </div>
            </div>

            {showRemForm ? (
              <form
                onSubmit={handleCreateRemediation}
                className="p-3.5 rounded-md border border-[var(--border)] bg-[var(--surface-well)] space-y-3"
              >
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <label htmlFor="drawer-rem-owner" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                      Owner
                    </label>
                    <input
                      id="drawer-rem-owner"
                      type="text"
                      value={remOwner}
                      onChange={(e) => setRemOwner(e.target.value)}
                      required
                      className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="drawer-rem-priority" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                      Priority
                    </label>
                    <select
                      id="drawer-rem-priority"
                      value={remPriority}
                      onChange={(e) => setRemPriority(e.target.value as RemediationPriority)}
                      className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                    >
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                    </select>
                  </div>
                </div>
                <div className="space-y-1">
                  <label htmlFor="drawer-rem-due" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                    Target Due Date (optional)
                  </label>
                  <input
                    id="drawer-rem-due"
                    type="date"
                    value={remDueDate}
                    onChange={(e) => setRemDueDate(e.target.value)}
                    className="w-full sm:w-48 h-8 px-2.5 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="drawer-rem-notes" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                    Mitigation Plan &amp; Notes
                  </label>
                  <textarea
                    id="drawer-rem-notes"
                    rows={2}
                    value={remNotes}
                    onChange={(e) => setRemNotes(e.target.value)}
                    placeholder={active.remediationSummary || 'Describe remediation steps...'}
                    className="w-full p-2.5 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                  />
                </div>
                <div className="flex justify-end">
                  <Button type="submit" variant="primary" size="sm" disabled={savingRem}>
                    {savingRem ? 'Creating...' : 'Save Remediation Item'}
                  </Button>
                </div>
              </form>
            ) : null}

            {loadingDetail ? (
              <p className="text-xs text-[var(--ink-muted)]">Loading linked remediations...</p>
            ) : active.remediations && active.remediations.length > 0 ? (
              <ul className="space-y-2">
                {active.remediations.map((rem) => (
                  <li
                    key={rem.id}
                    className="p-3 rounded-md border border-[var(--border)] bg-[var(--surface-well)] text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[var(--ink)]">{rem.id}</span>
                      <span className="text-[var(--ink-secondary)] font-medium">
                        {REMEDIATION_STATUS_LABELS[rem.status]}
                      </span>
                    </div>
                    <div className="text-[11px] text-[var(--ink-muted)]">
                      Owner: {rem.owner} · Priority: {rem.priority}
                      {rem.dueDate ? ` · Due: ${rem.dueDate}` : ''}
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-[var(--ink-muted)]">
                No remediation items linked to this finding yet.
              </p>
            )}
          </div>
        ) : null}

        {isPersisted ? (
          <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
            <h3 className="text-xs font-semibold text-[var(--ink)]">
              Investigation Notes (Append-Only)
            </h3>
            <form onSubmit={handleAddNote} className="space-y-2">
              <textarea
                aria-label="Add investigation note"
                rows={2}
                value={noteText}
                onChange={(e) => setNoteText(e.target.value)}
                placeholder="Record analyst observations without altering historical evidence..."
                className="w-full p-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
              />
              <div className="flex justify-end">
                <Button type="submit" variant="secondary" size="sm" disabled={savingNote}>
                  {savingNote ? 'Saving...' : 'Append Note'}
                </Button>
              </div>
            </form>
            {active.investigationNotes && active.investigationNotes.length > 0 ? (
              <ul className="space-y-2">
                {active.investigationNotes.map((entry) => (
                  <li
                    key={entry.id}
                    className="p-3 rounded-md border border-[var(--border-subtle)] bg-[var(--surface-well)] text-xs space-y-1"
                  >
                    <p className="text-[var(--ink-secondary)] leading-relaxed">{entry.note}</p>
                    <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                      {entry.author} · {formatShortTime(entry.createdAt)}
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-[var(--ink-muted)]">No investigation notes recorded yet.</p>
            )}
          </div>
        ) : null}

        {active.correlatedFindingIds.length > 0 ? (
          <div className="space-y-1.5">
            <h3 className="text-xs font-semibold text-[var(--ink)]">
              Correlated Findings ({formatFindingProvenanceSubtitle(active)})
            </h3>
            <div className="flex flex-wrap gap-2 font-mono text-xs text-[var(--accent)]">
              {active.correlatedFindingIds.map((corrId) => (
                <span key={corrId}>{corrId}</span>
              ))}
            </div>
          </div>
        ) : null}

        <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold text-[var(--ink)]">
              Sanitized Evidence (Immutable Historical Record)
            </h3>
            <Button variant="ghost" size="sm" onClick={handleCopyJson}>
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied JSON' : 'Copy JSON'}</span>
            </Button>
          </div>

          {active.evidence && active.evidence.length > 0 ? (
            <div className="space-y-3">
              {active.evidence.map((ev) => (
                <div
                  key={ev.id}
                  className="border border-[var(--border)] rounded-md overflow-hidden bg-[var(--surface-well)]"
                >
                  <div className="px-3 py-2 border-b border-[var(--border-subtle)] flex items-center justify-between text-[11px] text-[var(--ink-muted)]">
                    <span className="font-mono">{ev.evidenceType}</span>
                    <span>{ev.redacted ? 'Redacted · Safe excerpt' : 'Raw excerpt'}</span>
                  </div>
                  <pre className="p-3 text-xs font-mono text-[var(--ink-secondary)] overflow-x-auto whitespace-pre-wrap leading-relaxed">
                    <code>{ev.content}</code>
                  </pre>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-[var(--ink-muted)]">No evidence excerpts attached.</p>
          )}
        </div>
      </div>
    </Drawer>
  );
}
