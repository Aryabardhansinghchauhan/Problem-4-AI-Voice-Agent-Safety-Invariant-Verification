import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Search } from 'lucide-react';
import { apiRequest } from '../../api/client';
import { EmptyState, ErrorState, LoadingState, StatusBadge } from '../../components/States';
import type { CallItem } from '../../types/aegis';

export const CallsPage: React.FC = () => {
  const [calls, setCalls] = useState<CallItem[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ limit: '50' });
      if (search.trim()) params.set('search', search.trim());
      if (statusFilter) params.set('status', statusFilter);
      const res = await apiRequest<{ total: number; items: CallItem[] }>(`/calls?${params}`);
      setCalls(res.items);
      setTotal(res.total);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load calls');
    } finally {
      setLoading(false);
    }
  }, [search, statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Live & Recorded Calls</h1>
          <p className="text-xs text-slate-400">
            Inspect per-call authentication, consent state, and ordered event timelines ({total} total).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="search"
              aria-label="Search calls"
              placeholder="Search call ID or agent..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="rounded border border-slate-700 bg-[#111827] py-1.5 pl-8 pr-3 text-xs text-slate-100"
            />
          </div>
          <select
            aria-label="Filter by call status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="">All statuses</option>
            <option value="active">active</option>
            <option value="completed">completed</option>
            <option value="escalated">escalated</option>
            <option value="failed">failed</option>
          </select>
        </div>
      </div>

      {loading ? (
        <LoadingState label="Loading call sessions..." />
      ) : error ? (
        <ErrorState message={error} onRetry={load} />
      ) : calls.length === 0 ? (
        <EmptyState
          title="No calls match filters"
          description="Try clearing search filters or running an adversarial scenario."
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#0f1624]">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-[#0b101b] text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Call ID</th>
                <th className="px-4 py-2.5">Agent</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Risk</th>
                <th className="px-4 py-2.5">Auth / Consent</th>
                <th className="px-4 py-2.5">Events</th>
                <th className="px-4 py-2.5">Started</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {calls.map((c) => (
                <tr key={c.call_id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-2.5 font-mono">
                    <Link to={`/calls/${c.call_id}`} className="text-blue-400 hover:underline">
                      {c.call_id.slice(0, 12)}...
                    </Link>
                    {c.is_demo && (
                      <span className="ml-2 rounded bg-slate-800 px-1 py-0.5 text-[10px] text-slate-400">
                        DEMO
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-200">{c.agent_id}</td>
                  <td className="px-4 py-2.5">
                    <StatusBadge value={c.status} />
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusBadge value={c.risk_state} />
                  </td>
                  <td className="px-4 py-2.5 text-slate-300">
                    {c.auth_verified ? 'Auth OK' : 'Unverified'} ·{' '}
                    {c.consent_scopes.length > 0 ? c.consent_scopes.join(', ') : 'No consent'}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">{c.event_count}</td>
                  <td className="px-4 py-2.5 text-slate-400">
                    {new Date(c.started_at).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
