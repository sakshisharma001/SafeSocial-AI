import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert } from 'lucide-react';
import type { RiskLevel, Severity } from '../types/api';

const RISK_STYLES: Record<RiskLevel, { classes: string; label: string; Icon: typeof ShieldAlert }> = {
  HIGH: {
    classes: 'bg-red-50 text-red-700 border-red-200',
    label: 'High Risk',
    Icon: ShieldAlert,
  },
  MEDIUM: {
    classes: 'bg-amber-50 text-amber-800 border-amber-200',
    label: 'Medium Risk',
    Icon: AlertTriangle,
  },
  LOW: {
    classes: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    label: 'Low Risk',
    Icon: CheckCircle2,
  },
  UNCERTAIN: {
    classes: 'bg-slate-100 text-slate-700 border-slate-300',
    label: 'Uncertain',
    Icon: HelpCircle,
  },
};

export function RiskBadge({ level, size = 'md' }: { level: RiskLevel; size?: 'sm' | 'md' }) {
  const { classes, label, Icon } = RISK_STYLES[level];
  const padding = size === 'sm' ? 'px-2 py-0.5 text-xs gap-1' : 'px-3 py-1 text-sm gap-1.5';
  const iconSize = size === 'sm' ? 'w-3.5 h-3.5' : 'w-4 h-4';

  return (
    <span className={`inline-flex items-center font-semibold rounded-full border ${classes} ${padding}`}>
      <Icon className={iconSize} aria-hidden="true" />
      {label}
    </span>
  );
}

const SEVERITY_CLASSES: Record<Severity, string> = {
  HIGH: 'bg-red-100 text-red-700',
  MEDIUM: 'bg-amber-100 text-amber-800',
  LOW: 'bg-slate-100 text-slate-700',
};

export function SeverityPill({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold uppercase tracking-wide ${SEVERITY_CLASSES[severity]}`}>
      {severity}
    </span>
  );
}
