import type { SessionAuditEntry, UiPreferences } from '../types/domain';

const PREFERENCES_KEY = 'aegislab.unified.preferences.v1';
const AUDIT_LOG_KEY = 'aegislab.unified.sessionAudit.v1';

export const DEFAULT_PREFERENCES: UiPreferences = {
  theme: 'dark',
  defaultPreviewMode: 'demo',
  defaultOperatingMode: 'unified',
  compactSidebar: true,
};

function getSafeStorage(): Storage | null {
  try {
    return typeof window !== 'undefined' ? window.localStorage : null;
  } catch {
    return null;
  }
}

export function loadPreferences(): UiPreferences {
  const storage = getSafeStorage();
  if (!storage) {
    return { ...DEFAULT_PREFERENCES };
  }
  try {
    const raw = storage.getItem(PREFERENCES_KEY);
    if (!raw) {
      return { ...DEFAULT_PREFERENCES };
    }
    const parsed = JSON.parse(raw) as Partial<UiPreferences>;
    return {
      theme: parsed.theme === 'light' ? 'light' : 'dark',
      defaultPreviewMode: parsed.defaultPreviewMode === 'empty' ? 'empty' : 'demo',
      defaultOperatingMode: parsed.defaultOperatingMode === 'individual' ? 'individual' : 'unified',
      compactSidebar: typeof parsed.compactSidebar === 'boolean' ? parsed.compactSidebar : true,
    };
  } catch {
    return { ...DEFAULT_PREFERENCES };
  }
}

export function savePreferences(preferences: UiPreferences): void {
  const storage = getSafeStorage();
  if (!storage) {
    return;
  }
  try {
    storage.setItem(PREFERENCES_KEY, JSON.stringify(preferences));
  } catch {
    // Ignore storage restrictions.
  }
}

export function loadSessionAuditLog(): SessionAuditEntry[] {
  const storage = getSafeStorage();
  if (!storage) {
    return [];
  }
  try {
    const raw = storage.getItem(AUDIT_LOG_KEY);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as SessionAuditEntry[]).slice(0, 100) : [];
  } catch {
    return [];
  }
}

export function saveSessionAuditLog(entries: SessionAuditEntry[]): void {
  const storage = getSafeStorage();
  if (!storage) {
    return;
  }
  try {
    storage.setItem(AUDIT_LOG_KEY, JSON.stringify(entries.slice(0, 100)));
  } catch {
    // Ignore storage write restrictions.
  }
}

export function clearSessionAuditLog(): void {
  const storage = getSafeStorage();
  if (!storage) {
    return;
  }
  try {
    storage.removeItem(AUDIT_LOG_KEY);
  } catch {
    // Ignore storage errors.
  }
}
