import {
  AlertCircle,
  AlertTriangle,
  CircleSlash,
  Clock,
  FileCode2,
  Info,
  ShieldAlert,
} from 'lucide-react';
import type { IntegrationStatus, RiskSeverity } from '../../types/domain';

const SEVERITY_CONFIG: Record<
  RiskSeverity,
  { label: string; colorClass: string; Icon: typeof AlertCircle }
> = {
  critical: {
    label: 'Critical',
    colorClass: 'text-[var(--status-critical)]',
    Icon: ShieldAlert,
  },
  high: {
    label: 'High',
    colorClass: 'text-[var(--status-high)]',
    Icon: AlertTriangle,
  },
  medium: {
    label: 'Medium',
    colorClass: 'text-[var(--status-medium)]',
    Icon: AlertCircle,
  },
  low: {
    label: 'Low',
    colorClass: 'text-[var(--status-low)]',
    Icon: Info,
  },
  informational: {
    label: 'Informational',
    colorClass: 'text-[var(--status-info)]',
    Icon: Info,
  },
};

export function SeverityText({ severity, prefix }: { severity: RiskSeverity; prefix?: string }) {
  const { label, colorClass, Icon } = SEVERITY_CONFIG[severity];
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${colorClass}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{prefix ? `${prefix} ${label}` : label}</span>
    </span>
  );
}

const INTEGRATION_CONFIG: Record<
  IntegrationStatus,
  { colorClass: string; Icon: typeof Clock }
> = {
  not_connected: {
    colorClass: 'text-[var(--ink-muted)]',
    Icon: CircleSlash,
  },
  contract_defined: {
    colorClass: 'text-[var(--accent)]',
    Icon: FileCode2,
  },
  planned: {
    colorClass: 'text-[var(--status-medium)]',
    Icon: Clock,
  },
};

export function IntegrationStatusText({
  status,
  label,
}: {
  status: IntegrationStatus;
  label: string;
}) {
  const { colorClass, Icon } = INTEGRATION_CONFIG[status];
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${colorClass}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}
