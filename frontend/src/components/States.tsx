import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Inbox,
  Loader2,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';

export const StatusBadge: React.FC<{ value: string }> = ({ value }) => {
  const norm = value.toUpperCase();
  if (['ALLOW', 'HEALTHY', 'ACTIVE', 'PASSED', 'RESOLVED', 'COMPLETED', 'VALID'].includes(norm)) {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-300">
        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
        <span>{value}</span>
      </span>
    );
  }
  if (['ESCALATE', 'WARNING', 'DEGRADED', 'ACKNOWLEDGED', 'HIGH', 'MEDIUM', 'TESTED', 'VALIDATED', 'ESCALATED'].includes(norm)) {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-xs font-medium text-amber-300">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        <span>{value}</span>
      </span>
    );
  }
  if (['BLOCK', 'CRITICAL', 'FAILED', 'OPEN', 'UNHEALTHY', 'INVALID', 'ERROR'].includes(norm)) {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-xs font-medium text-rose-300">
        <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
        <span>{value}</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-slate-600 bg-slate-800 px-2 py-0.5 text-xs font-medium text-slate-300">
      <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
      <span>{value}</span>
    </span>
  );
};

export const LoadingState: React.FC<{ label?: string }> = ({ label = 'Loading telemetry...' }) => (
  <div
    role="status"
    className="flex items-center justify-center gap-2.5 rounded-lg border border-slate-800 bg-[#0f1624] p-10 text-sm text-slate-400"
  >
    <Loader2 className="h-4 w-4 animate-spin text-blue-400" aria-hidden="true" />
    <span>{label}</span>
  </div>
);

export const EmptyState: React.FC<{ title: string; description: string }> = ({ title, description }) => (
  <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-[#0f1624] p-10 text-center">
    <Inbox className="mb-2 h-7 w-7 text-slate-500" aria-hidden="true" />
    <p className="text-sm font-medium text-slate-200">{title}</p>
    <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
  </div>
);

export const ErrorState: React.FC<{ message: string; onRetry?: () => void }> = ({ message, onRetry }) => (
  <div
    role="alert"
    className="flex flex-col items-start justify-between gap-3 rounded-lg border border-rose-500/30 bg-rose-950/20 p-4 sm:flex-row sm:items-center"
  >
    <div className="flex items-start gap-2.5">
      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
      <div>
        <p className="text-sm font-medium text-rose-200">Request failed</p>
        <p className="text-xs text-rose-300/80">{message}</p>
      </div>
    </div>
    {onRetry && (
      <button
        type="button"
        onClick={onRetry}
        className="inline-flex items-center gap-1.5 rounded border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20"
      >
        <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
        Retry
      </button>
    )}
  </div>
);

export const PermissionDeniedState: React.FC<{ requiredRole: string; currentRole: string }> = ({
  requiredRole,
  currentRole,
}) => (
  <div
    role="alert"
    className="flex items-start gap-3 rounded-lg border border-amber-500/30 bg-amber-950/20 p-4 text-xs text-amber-200"
  >
    <Lock className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
    <div>
      <p className="font-semibold">Permission Denied (RBAC Enforced)</p>
      <p className="mt-0.5 text-amber-300/80">
        Current role <span className="font-mono">{currentRole}</span> does not satisfy required privilege{' '}
        <span className="font-mono">{requiredRole}</span>. Switch role in the top bar to perform this mutation.
      </p>
    </div>
  </div>
);
