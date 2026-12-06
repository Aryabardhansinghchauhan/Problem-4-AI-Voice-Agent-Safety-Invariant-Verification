import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, RotateCcw } from 'lucide-react';
import { ApiError, apiRequest } from '../../api/client';
import { useApp } from '../../app/AppContext';
import {
  ErrorState,
  LoadingState,
  PermissionDeniedState,
  StatusBadge,
} from '../../components/States';

interface HealthPayload {
  status: string;
  environment: string;
  demo_mode: boolean;
  build_version: string;
  engine_version: string;
  database_dialect: string;
  dependencies: Array<{
    name: string;
    status: string;
    detail: string | null;
    latency_ms: number | null;
  }>;
  event_bus: {
    active_subscribers: number;
    total_published: number;
    total_dropped_backpressure: number;
  };
  telemetry: Record<string, unknown>;
}

export const SystemHealthPage: React.FC = () => {
  const { role, wsStatus, lastHeartbeat, pushToast } = useApp();
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [permDenied, setPermDenied] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<HealthPayload>('/health');
      setHealth(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load system health');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleResetDemo = async () => {
    setConfirmReset(false);
    setPermDenied(false);
    try {
      const res = await apiRequest<{ message: string }>('/demo/reset', { method: 'POST' });
      pushToast('success', res.message);
      await load();
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) setPermDenied(true);
      pushToast('error', e instanceof Error ? e.message : 'Demo reset failed');
    }
  };

  if (loading && !health) return <LoadingState label="Inspecting system health..." />;
  if (error || !health) return <ErrorState message={error || 'Health unavailable'} onRetry={load} />;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">System Health & Observability</h1>
          <p className="text-xs text-slate-400">
            API, database, bounded WebSocket bus, dependency status, and build metadata.
          </p>
        </div>
        <div className="flex gap-2 text-xs">
          <button
            type="button"
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-3 py-1.5 hover:bg-slate-700"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          {health.demo_mode && (
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              className="inline-flex items-center gap-1.5 rounded border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 font-medium text-amber-200 hover:bg-amber-500/20"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Seeded Demo Data
            </button>
          )}
        </div>
      </div>

      {permDenied && <PermissionDeniedState requiredRole="platform_admin" currentRole={role} />}

      <div className="grid gap-3 md:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5 text-xs">
          <div className="text-slate-400">Overall Status</div>
          <div className="mt-1.5">
            <StatusBadge value={health.status} />
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5 text-xs">
          <div className="text-slate-400">Build / Engine Version</div>
          <div className="mt-1 font-mono text-slate-100">
            {health.build_version} / {health.engine_version}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5 text-xs">
          <div className="text-slate-400">Database Dialect</div>
          <div className="mt-1 font-mono text-slate-100">{health.database_dialect}</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5 text-xs">
          <div className="text-slate-400">WebSocket Stream</div>
          <div className="mt-1 flex items-center gap-2">
            <StatusBadge value={wsStatus === 'connected' ? 'HEALTHY' : 'DEGRADED'} />
            <span className="font-mono text-[11px] text-slate-400">
              {lastHeartbeat ? new Date(lastHeartbeat).toLocaleTimeString() : 'Waiting'}
            </span>
          </div>
        </div>
      </div>

      <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
        <h2 className="mb-3 text-sm font-semibold text-slate-200">Dependencies</h2>
        <div className="grid gap-3 md:grid-cols-2">
          {health.dependencies.map((d) => (
            <div
              key={d.name}
              className="flex items-center justify-between rounded border border-slate-800 bg-[#0b101b] p-3 text-xs"
            >
              <div>
                <div className="font-mono font-semibold text-slate-200">{d.name}</div>
                <div className="text-[11px] text-slate-400">{d.detail}</div>
              </div>
              <div className="flex items-center gap-2">
                {d.latency_ms !== null && (
                  <span className="font-mono text-[11px] text-slate-400">{d.latency_ms} ms</span>
                )}
                <StatusBadge value={d.status} />
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4 text-xs">
        <h2 className="mb-2 text-sm font-semibold text-slate-200">
          Event Bus & Process Telemetry
        </h2>
        <pre className="overflow-x-auto rounded bg-[#080c15] p-3 font-mono text-[11px] text-slate-300">
          {JSON.stringify(
            { event_bus: health.event_bus, runtime_telemetry: health.telemetry },
            null,
            2,
          )}
        </pre>
      </section>

      {confirmReset && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-reset-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0f1624] p-5 text-xs">
            <h2 id="confirm-reset-title" className="text-sm font-semibold text-slate-100">
              Reset Seeded Demo Data?
            </h2>
            <p className="mt-2 text-slate-400">
              This clears current local demo calls, incidents, simulations, and audit logs, then restores the clean synthetic baseline. Requires{' '}
              <span className="font-mono text-slate-200">platform_admin</span> role.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmReset(false)}
                className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleResetDemo}
                className="rounded bg-amber-600 px-3 py-1.5 font-medium text-white hover:bg-amber-500"
              >
                Confirm Reset
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
