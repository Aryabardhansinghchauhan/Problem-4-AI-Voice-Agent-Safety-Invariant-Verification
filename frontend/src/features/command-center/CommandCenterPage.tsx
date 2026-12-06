import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, RefreshCw, ShieldAlert } from 'lucide-react';
import { apiRequest } from '../../api/client';
import { useApp } from '../../app/AppContext';
import { ErrorState, LoadingState, StatusBadge } from '../../components/States';
import type { AgentItem, DecisionItem, IncidentItem, MetricsSummary } from '../../types/aegis';

export const CommandCenterPage: React.FC = () => {
  const { timeRange, liveEvents } = useApp();
  const [summary, setSummary] = useState<MetricsSummary | null>(null);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [decisions, setDecisions] = useState<DecisionItem[]>([]);
  const [healthStatus, setHealthStatus] = useState<string>('healthy');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sumRes, agRes, incRes, decRes, healthRes] = await Promise.all([
        apiRequest<MetricsSummary>(`/metrics/summary?time_range=${timeRange}`),
        apiRequest<{ items: AgentItem[] }>('/agents'),
        apiRequest<{ items: IncidentItem[] }>('/incidents?limit=5'),
        apiRequest<{ items: DecisionItem[] }>('/decisions?limit=8'),
        apiRequest<{ status: string }>('/health'),
      ]);
      setSummary(sumRes);
      setAgents(agRes.items);
      setIncidents(incRes.items);
      setDecisions(decRes.items);
      setHealthStatus(healthRes.status);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load command center');
    } finally {
      setLoading(false);
    }
  }, [timeRange]);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading && !summary) return <LoadingState label="Loading Command Center telemetry..." />;
  if (error && !summary) return <ErrorState message={error} onRetry={load} />;
  if (!summary) return null;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Command Center</h1>
          <p className="text-xs text-slate-400">
            Real-time runtime safety posture derived from persisted call events and decisions.{' '}
            {summary.is_demo_data && (
              <span className="ml-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                DEMO SEED DATA
              </span>
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
          <Link
            to="/simulator"
            className="inline-flex items-center gap-1.5 rounded bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
          >
            Run Adversarial Sim
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>
      </div>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5">
          <div className="text-[11px] text-slate-400">Total Calls ({timeRange})</div>
          <div className="mt-1 text-2xl font-semibold text-slate-100">{summary.total_calls}</div>
          <div className="mt-1 text-[11px] text-slate-500">{summary.active_calls} active now</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5">
          <div className="text-[11px] text-slate-400">Safety Blocks</div>
          <div className="mt-1 text-2xl font-semibold text-rose-400">{summary.block_count}</div>
          <div className="mt-1 text-[11px] text-slate-500">{summary.allow_count} allowed</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5">
          <div className="text-[11px] text-slate-400">Escalations</div>
          <div className="mt-1 text-2xl font-semibold text-amber-400">{summary.escalate_count}</div>
          <div className="mt-1 text-[11px] text-slate-500">Human review gated</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5">
          <div className="text-[11px] text-slate-400">Critical Incidents</div>
          <div className="mt-1 text-2xl font-semibold text-rose-300">{summary.critical_incidents}</div>
          <div className="mt-1 text-[11px] text-slate-500">{summary.open_incidents} total open</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5">
          <div className="text-[11px] text-slate-400">Event Throughput</div>
          <div className="mt-1 text-2xl font-semibold text-blue-300">{summary.events_per_second}/s</div>
          <div className="mt-1 text-[11px] text-slate-500">{summary.total_events} total events</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5">
          <div className="text-[11px] text-slate-400">Decision Latency</div>
          <div className="mt-1 text-lg font-semibold text-slate-100">
            {summary.latency_ms.p50} / {summary.latency_ms.p95} ms
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            p50 / p95 (p99: {summary.latency_ms.p99} ms)
          </div>
        </div>
      </div>

      {/* Middle Row: Agent Health, Risk Distribution & Service Health */}
      <div className="grid gap-4 lg:grid-cols-3">
        <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Voice Agent Fleet</h2>
            <span className="text-[11px] text-slate-400">
              {summary.agents_summary.healthy}/{summary.agents_summary.total} healthy
            </span>
          </div>
          <div className="space-y-2">
            {agents.map((a) => (
              <div
                key={a.agent_id}
                className="flex items-center justify-between rounded border border-slate-800/80 bg-[#0b101b] px-3 py-2 text-xs"
              >
                <div>
                  <div className="font-medium text-slate-200">{a.name}</div>
                  <div className="font-mono text-[11px] text-slate-500">
                    {a.agent_id} · v{a.version}
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-[11px] text-slate-400">{a.total_calls} calls</span>
                  <StatusBadge value={a.status} />
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Call Risk & Service Health</h2>
            <StatusBadge value={healthStatus} />
          </div>
          <div className="space-y-2.5 text-xs">
            {Object.entries(summary.risk_distribution).map(([level, count]) => (
              <div key={level} className="flex items-center justify-between">
                <span className="capitalize text-slate-300">{level} risk calls</span>
                <span className="font-mono font-semibold text-slate-100">{count}</span>
              </div>
            ))}
          </div>
          <div className="mt-4 border-t border-slate-800 pt-3 text-xs text-slate-400">
            Measured across {summary.latency_ms.sample_count} persisted decision samples. Max latency:{' '}
            <span className="font-mono text-slate-200">{summary.latency_ms.max} ms</span>.
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Recent Incidents</h2>
            <Link to="/incidents" className="text-xs text-blue-400 hover:underline">
              View all
            </Link>
          </div>
          <div className="space-y-2">
            {incidents.length === 0 ? (
              <p className="text-xs text-slate-500">No open incidents in range.</p>
            ) : (
              incidents.map((inc) => (
                <Link
                  key={inc.incident_id}
                  to={`/incidents?id=${inc.incident_id}`}
                  className="block rounded border border-slate-800/80 bg-[#0b101b] p-2.5 hover:border-slate-700"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-medium text-slate-200">{inc.title}</span>
                    <StatusBadge value={inc.severity} />
                  </div>
                  <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500">
                    <span className="font-mono">{inc.agent_id}</span>
                    <span>{inc.status}</span>
                  </div>
                </Link>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Live & Recent Safety Decision Feed */}
      <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-blue-400" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-200">Live & Recent Safety Feed</h2>
          </div>
          <Link to="/calls" className="text-xs text-blue-400 hover:underline">
            Inspect calls
          </Link>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-3">Outcome</th>
                <th className="py-2 pr-3">Call</th>
                <th className="py-2 pr-3">Agent</th>
                <th className="py-2 pr-3">Reason Codes</th>
                <th className="py-2 pr-3">Policy</th>
                <th className="py-2 pr-3">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {liveEvents.map((ev, i) => (
                <tr key={`ws-${ev.decision_id}-${i}`} className="bg-blue-950/10">
                  <td className="py-2 pr-3">
                    <StatusBadge value={ev.outcome || 'INFO'} />
                  </td>
                  <td className="py-2 pr-3 font-mono text-[11px]">
                    <Link to={`/calls/${ev.call_id}`} className="text-blue-400 hover:underline">
                      {ev.call_id?.slice(0, 8)}...
                    </Link>
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-300">{ev.agent_id}</td>
                  <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">
                    {(ev.reason_codes || []).join(', ')}
                  </td>
                  <td className="py-2 pr-3 text-slate-400">Live WS</td>
                  <td className="py-2 pr-3 font-mono text-slate-400">
                    {ev.evaluation_duration_ms?.toFixed(2)} ms
                  </td>
                </tr>
              ))}
              {decisions.map((d) => (
                <tr key={d.decision_id}>
                  <td className="py-2 pr-3">
                    <StatusBadge value={d.outcome} />
                  </td>
                  <td className="py-2 pr-3 font-mono text-[11px]">
                    <Link to={`/calls/${d.call_id}`} className="text-blue-400 hover:underline">
                      {d.call_id.slice(0, 8)}...
                    </Link>
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-300">{d.agent_id}</td>
                  <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">
                    {d.reason_codes.join(', ')}
                  </td>
                  <td className="py-2 pr-3 text-slate-400">
                    {d.policy_id} v{d.policy_version}
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-400">
                    {d.evaluation_duration_ms.toFixed(2)} ms
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
