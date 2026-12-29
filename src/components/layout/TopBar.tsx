import { ChevronRight, Menu, Moon, Sun } from 'lucide-react';
import { getNavItemById } from '../../data/navigation';
import type { NavSectionId } from '../../types/navigation';
import { Button } from '../ui/Button';

export interface TopBarProps {
  activeSection: NavSectionId;
  onOpenMobileMenu: () => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
  onInspectArchitecture: () => void;
}

export function TopBar({
  activeSection,
  onOpenMobileMenu,
  theme,
  onToggleTheme,
  onInspectArchitecture,
}: TopBarProps) {
  const current = getNavItemById(activeSection);

  return (
    <header className="sticky top-0 z-30 h-14 bg-[var(--surface)]/95 backdrop-blur-sm border-b border-[var(--border)] px-4 sm:px-6 flex items-center justify-between gap-4">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="lg:hidden p-2 -ml-2 rounded-md text-[var(--ink-secondary)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)] cursor-pointer shrink-0"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div className="flex items-center gap-1.5 text-sm min-w-0">
          <span className="hidden sm:inline text-[var(--ink-muted)] whitespace-nowrap shrink-0">
            AegisLab Unified
          </span>
          <ChevronRight
            className="hidden sm:inline w-3.5 h-3.5 text-[var(--ink-muted)] shrink-0"
            aria-hidden="true"
          />
          <span className="font-medium text-[var(--ink)] truncate">{current.label}</span>
        </div>
      </div>

      <div className="flex items-center gap-2 shrink-0">
        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          className="inline-flex items-center justify-center w-9 h-9 rounded-md text-[var(--ink-secondary)] hover:text-[var(--ink)] hover:bg-[var(--surface-subtle)] border border-transparent hover:border-[var(--border)] transition-colors cursor-pointer shrink-0"
        >
          {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
        </button>
        <Button variant="secondary" size="sm" onClick={onInspectArchitecture}>
          Service Contracts
        </Button>
      </div>
    </header>
  );
}
