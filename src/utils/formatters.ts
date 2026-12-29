import type {
  ActivityCategory,
  ActivityEntry,
  RiskDistributionItem,
  SessionAuditEntry,
} from '../types/domain';

export interface SeverityPercentageRow extends RiskDistributionItem {
  percentage: number;
}

export function calculateRiskPercentages(
  items: RiskDistributionItem[],
): SeverityPercentageRow[] {
  const total = items.reduce((sum, item) => sum + Math.max(0, item.count), 0);
  return items.map((item) => {
    const safeCount = Math.max(0, item.count);
    const percentage = total === 0 ? 0 : Math.round((safeCount / total) * 100);
    return {
      ...item,
      count: safeCount,
      percentage,
    };
  });
}

export function filterActivities(
  entries: ActivityEntry[],
  category: ActivityCategory | 'all',
  query: string,
): ActivityEntry[] {
  const normalizedQuery = query.trim().toLowerCase();
  return entries.filter((entry) => {
    const matchesCategory = category === 'all' || entry.category === category;
    if (!matchesCategory) {
      return false;
    }
    if (!normalizedQuery) {
      return true;
    }
    return (
      entry.title.toLowerCase().includes(normalizedQuery) ||
      entry.detail.toLowerCase().includes(normalizedQuery) ||
      entry.actor.toLowerCase().includes(normalizedQuery)
    );
  });
}

export function escapeCsvCell(value: string | number): string {
  const text = String(value);
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function serializeAuditLogCsv(entries: SessionAuditEntry[]): string {
  const header = ['Timestamp', 'Category', 'Action', 'Details'].join(',');
  const rows = entries.map((entry) =>
    [
      escapeCsvCell(entry.timestamp),
      escapeCsvCell(entry.category),
      escapeCsvCell(entry.action),
      escapeCsvCell(entry.details),
    ].join(','),
  );
  return [header, ...rows].join('\n');
}

export function formatShortTime(isoTimestamp: string): string {
  const date = new Date(isoTimestamp);
  if (Number.isNaN(date.getTime())) {
    return isoTimestamp;
  }
  return date.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

export function appendAuditEntry(
  existing: SessionAuditEntry[],
  next: Omit<SessionAuditEntry, 'id' | 'timestamp'>,
  maxEntries = 100,
): SessionAuditEntry[] {
  const entry: SessionAuditEntry = {
    id: `session-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    action: next.action,
    category: next.category,
    details: next.details,
  };
  return [entry, ...existing].slice(0, Math.max(1, maxEntries));
}

export function triggerFileDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = 'noopener';
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
