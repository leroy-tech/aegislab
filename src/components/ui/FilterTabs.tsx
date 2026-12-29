export interface FilterTabOption<T extends string> {
  value: T;
  label: string;
  count?: number;
}

export interface FilterTabsProps<T extends string> {
  options: FilterTabOption<T>[];
  value: T;
  onChange: (value: T) => void;
  ariaLabel: string;
  className?: string;
}

export function FilterTabs<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  className = '',
}: FilterTabsProps<T>) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={`inline-flex items-center gap-1 p-1 rounded-md bg-[var(--surface-subtle)] border border-[var(--border-subtle)] overflow-x-auto max-w-full ${className}`}
    >
      {options.map((option) => {
        const isActive = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            role="tab"
            aria-selected={isActive}
            onClick={() => onChange(option.value)}
            className={`px-3 py-1.5 text-xs font-medium rounded-sm whitespace-nowrap shrink-0 transition-colors duration-150 cursor-pointer ${
              isActive
                ? 'bg-[var(--surface)] text-[var(--ink)] border border-[var(--border)]'
                : 'text-[var(--ink-muted)] hover:text-[var(--ink)] border border-transparent'
            }`}
          >
            <span>{option.label}</span>
            {typeof option.count === 'number' ? (
              <span className="ml-1.5 font-mono tabular-nums text-[11px] opacity-75">
                {option.count}
              </span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}
