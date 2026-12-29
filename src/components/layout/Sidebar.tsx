import {
  BarChart3,
  BookOpen,
  Cpu,
  Crosshair,
  Database,
  EyeOff,
  FileText,
  FlaskConical,
  GitCompare,
  Globe,
  LayoutDashboard,
  Network,
  PackageCheck,
  Plug,
  Radar,
  Scale,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Workflow,
  Wrench,
  X,
} from 'lucide-react';
import type { ComponentType } from 'react';
import { ENGINE_DESCRIPTORS, EXTERNAL_V1_ENGINES } from '../../data/engines';
import { NAV_GROUPS, NAV_ITEMS } from '../../data/navigation';
import type { EngineId, OperatingMode } from '../../types/domain';
import type { NavSectionId } from '../../types/navigation';

const ICON_MAP: Record<string, ComponentType<{ className?: string; strokeWidth?: number }>> = {
  LayoutDashboard,
  Cpu,
  ShieldAlert,
  Crosshair,
  ShieldCheck,
  Database,
  Network,
  EyeOff,
  PackageCheck,
  Radar,
  FlaskConical,
  Globe,
  Wrench,
  GitCompare,
  BarChart3,
  Workflow,
  Scale,
  Plug,
  FileText,
  BookOpen,
  Settings,
};

export interface SidebarProps {
  activeSection: NavSectionId;
  activeEngineId: Exclude<EngineId, 'native'> | null;
  operatingMode: OperatingMode;
  onSelectSection: (sectionId: NavSectionId) => void;
  onSelectEngine: (engineId: Exclude<EngineId, 'native'>) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  compact: boolean;
}

function BrandMark() {
  return (
    <svg
      width="22"
      height="22"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="shrink-0 text-[var(--accent)]"
    >
      <path
        d="M12 2.5L4.5 5.6V11.6C4.5 16.4 7.7 20.4 12 21.8C16.3 20.4 19.5 16.4 19.5 11.6V5.6L12 2.5Z"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M12 6.8V17.2M7.8 11.5H16.2"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        opacity="0.7"
      />
    </svg>
  );
}

export function Sidebar({
  activeSection,
  activeEngineId,
  operatingMode,
  onSelectSection,
  onSelectEngine,
  mobileOpen,
  onCloseMobile,
  compact,
}: SidebarProps) {
  const navContent = (
    <div className="flex flex-col h-full bg-[var(--rail)] border-r border-[var(--border)]">
      <div className="h-14 px-4 border-b border-[var(--border-subtle)] flex items-center justify-between shrink-0">
        <button
          type="button"
          onClick={() => {
            onSelectSection('overview');
            onCloseMobile();
          }}
          className="flex items-center gap-2.5 text-left min-w-0 cursor-pointer"
          aria-label="AegisLab Unified home"
        >
          <BrandMark />
          <span className="font-display text-[15px] font-semibold tracking-tight text-[var(--ink)] whitespace-nowrap truncate">
            AegisLab Unified
          </span>
        </button>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="lg:hidden p-1.5 rounded-md text-[var(--ink-muted)] hover:text-[var(--ink)] hover:bg-[var(--surface-subtle)] cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav
        aria-label="Primary navigation"
        className="flex-1 overflow-y-auto clean-scroll px-3 py-3 space-y-4"
      >
        {operatingMode === 'individual' ? (
          <div>
            <div className="px-2.5 mb-1.5 text-[11px] font-medium text-[var(--accent)] tracking-[0.01em]">
              Engine Workspaces
            </div>
            <ul className="space-y-0.5">
              {EXTERNAL_V1_ENGINES.map((id) => {
                const label = ENGINE_DESCRIPTORS.find((e) => e.id === id)?.name ?? id;
                const isActive = activeEngineId === id;
                return (
                  <li key={id}>
                    <button
                      type="button"
                      onClick={() => {
                        onSelectEngine(id);
                        onCloseMobile();
                      }}
                      aria-current={isActive ? 'page' : undefined}
                      className={`w-full flex items-center justify-between px-2.5 rounded-md text-left transition-colors duration-150 cursor-pointer ${
                        compact ? 'py-1.5 text-[12.5px]' : 'py-1.5 text-[13px]'
                      } ${
                        isActive
                          ? 'bg-[var(--accent-subtle)] text-[var(--accent)] font-medium'
                          : 'text-[var(--ink-secondary)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)]'
                      }`}
                    >
                      <span className="truncate">{label}</span>
                      <span className="font-mono text-[10px] text-[var(--ink-muted)]">V1</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        ) : null}

        {NAV_GROUPS.map((group) => {
          const items = NAV_ITEMS.filter((item) => item.groupId === group.id);
          return (
            <div key={group.id}>
              <div className="px-2.5 mb-1.5 text-[11px] font-medium text-[var(--ink-muted)] tracking-[0.01em]">
                {group.label}
              </div>
              <ul className="space-y-0.5">
                {items.map((item) => {
                  const Icon = ICON_MAP[item.iconName] ?? LayoutDashboard;
                  const isActive = !activeEngineId && item.id === activeSection;
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => {
                          onSelectSection(item.id);
                          onCloseMobile();
                        }}
                        aria-current={isActive ? 'page' : undefined}
                        className={`w-full flex items-center gap-2.5 px-2.5 rounded-md text-left transition-colors duration-150 cursor-pointer ${
                          compact ? 'py-1.5 text-[12.5px]' : 'py-2 text-[13px]'
                        } ${
                          isActive
                            ? 'bg-[var(--accent-subtle)] text-[var(--accent)] font-medium'
                            : 'text-[var(--ink-secondary)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)] font-normal'
                        }`}
                      >
                        <Icon
                          className={`w-4 h-4 shrink-0 ${
                            isActive ? 'text-[var(--accent)]' : 'text-[var(--ink-muted)]'
                          }`}
                          strokeWidth={1.75}
                        />
                        <span className="truncate leading-snug">{item.label}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </nav>

      <div className="px-4 py-3 border-t border-[var(--border-subtle)] text-[11px] text-[var(--ink-muted)] whitespace-nowrap truncate shrink-0">
        {operatingMode === 'unified' ? 'Unified Mode' : 'Individual Mode'} · Phase 1
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block lg:w-[264px] lg:shrink-0 lg:sticky lg:top-0 lg:h-screen">
        {navContent}
      </aside>

      {mobileOpen ? (
        <div
          className="fixed inset-0 z-40 lg:hidden flex"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation menu"
        >
          <div
            className="fixed inset-0 bg-slate-950/55 backdrop-blur-[1px]"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-[280px] max-w-[85vw] h-full shadow-xl">
            {navContent}
          </aside>
        </div>
      ) : null}
    </>
  );
}
