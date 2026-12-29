import { useState, type ReactNode } from 'react';
import type { EngineId, OperatingMode } from '../../types/domain';
import type { NavSectionId } from '../../types/navigation';
import { Sidebar } from './Sidebar';
import { TopBar } from './TopBar';

export interface AppShellProps {
  activeSection: NavSectionId;
  activeEngineId: Exclude<EngineId, 'native'> | null;
  operatingMode: OperatingMode;
  onSelectSection: (sectionId: NavSectionId) => void;
  onSelectEngine: (engineId: Exclude<EngineId, 'native'>) => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
  compactSidebar: boolean;
  onInspectArchitecture: () => void;
  children: ReactNode;
}

export function AppShell({
  activeSection,
  activeEngineId,
  operatingMode,
  onSelectSection,
  onSelectEngine,
  theme,
  onToggleTheme,
  compactSidebar,
  onInspectArchitecture,
  children,
}: AppShellProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  return (
    <div className="min-h-screen flex bg-[var(--canvas)] text-[var(--ink)]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-2 focus:rounded-md focus:bg-[var(--accent)] focus:text-white focus:text-xs"
      >
        Skip to main content
      </a>
      <Sidebar
        activeSection={activeSection}
        activeEngineId={activeEngineId}
        operatingMode={operatingMode}
        onSelectSection={onSelectSection}
        onSelectEngine={onSelectEngine}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        compact={compactSidebar}
      />
      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          activeSection={activeSection}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          theme={theme}
          onToggleTheme={onToggleTheme}
          onInspectArchitecture={onInspectArchitecture}
        />
        <main
          id="main-content"
          className="flex-1 min-w-0 px-4 sm:px-6 lg:px-8 py-6 max-w-[1440px] w-full mx-auto"
        >
          {children}
        </main>
      </div>
    </div>
  );
}
