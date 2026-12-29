import type { ReactNode } from 'react';

export interface SectionPanelProps {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  bodyClassName?: string;
  className?: string;
  id?: string;
}

export function SectionPanel({
  title,
  subtitle,
  action,
  children,
  bodyClassName = 'p-5',
  className = '',
  id,
}: SectionPanelProps) {
  return (
    <section
      id={id}
      className={`bg-[var(--surface)] border border-[var(--border)] rounded-lg flex flex-col min-w-0 ${className}`}
    >
      <div className="px-5 py-4 border-b border-[var(--border-subtle)] flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold tracking-tight text-[var(--ink)] leading-snug">
            {title}
          </h2>
          {subtitle ? (
            <p className="mt-1 text-xs text-[var(--ink-muted)] leading-relaxed">{subtitle}</p>
          ) : null}
        </div>
        {action ? <div className="shrink-0 flex items-center gap-2">{action}</div> : null}
      </div>
      <div className={`min-w-0 flex-1 ${bodyClassName}`}>{children}</div>
    </section>
  );
}
