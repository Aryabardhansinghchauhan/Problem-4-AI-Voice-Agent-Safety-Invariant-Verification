import React, { useCallback, useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { apiRequest } from '../../api/client';
import { useApp } from '../../app/AppContext';
import { ErrorState, LoadingState, StatusBadge } from '../../components/States';

interface AnalyticsPayload {
  time_range: string;
  decisions_by_outcome: Array<{ outcome: string; count: number }>;
  violations_by_invariant: Array<{ invariant_id: string; count: number }>;
  throughput_series: Array<{ bucket: string; total: number; ALLOW: number; BLOCK: number; ESCALATE: number }>;
  latency_percentiles_ms: { p50: number; p95: number; p99: number; max: number };
  detection_quality: {
    labelled_sample_count: number;
    positive_definition: string;
    confusion_matrix: { tp: number; fp: number; tn: number; fn: number };
    precision: number | null;
    recall: number | null;
    false_positive_rate: number | null;
    false_negative_rate: number | null;
  } | null;
  simulation_pass_rate: {
    runs_count: number;
    total_cases: number;
    passed_cases: number;
    pass_rate: number | null;
  };
  policy_comparisons: Array<{
    policy_version_id: string;
    policy_id: string;
    version: number;
    status: string;
    total_decisions: number;
    allow: number;
    block: number;
    escalate: number;
    p95_latency_ms: number;
  }>;
}

export const AnalyticsPage: React.FC = () => {
  const { timeRange } = useApp();
  const [data, setData] = useState<AnalyticsPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<AnalyticsPayload>(`/metrics/analytics?time_range=${timeRange}`);
      setData(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load analytics');
    } finally {
      setLoading(false);
    }
  }, [timeRange]);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) return <LoadingState label="Computing analytics from persisted data..." />;
  if (error || !data) return <ErrorState message={error || 'No analytics data'} onRetry={load} />;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold text-slate-100">Safety Analytics & Detection Quality</h1>
        <p className="text-xs text-slate-400">
          All metrics are computed strictly from persisted database decisions, invariants, and labelled evaluation samples.
        </p>
      </div>

      {/* Latency & Sim Pass Rate */}
      <div className="grid gap-3 md:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5">
          <div className="text-[11px] text-slate-400">Decision Latency p50</div>
          <div className="mt-1 text-xl font-semibold text-slate-100">
            {data.latency_percentiles_ms.p50} ms
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5">
          <div className="text-[11px] text-slate-400">Decision Latency p95 / p99</div>
          <div className="mt-1 text-xl font-semibold text-slate-100">
            {data.latency_percentiles_ms.p95} / {data.latency_percentiles_ms.p99} ms
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5">
          <div className="text-[11px] text-slate-400">Simulator Suite Pass Rate</div>
          <div className="mt-1 text-xl font-semibold text-blue-300">
            {data.simulation_pass_rate.pass_rate !== null
              ? `${(data.simulation_pass_rate.pass_rate * 100).toFixed(1)}%`
              : 'Not run yet'}
          </div>
          <div className="text-[11px] text-slate-500">
            {data.simulation_pass_rate.passed_cases}/{data.simulation_pass_rate.total_cases} cases
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5">
          <div className="text-[11px] text-slate-400">Max Observed Latency</div>
          <div className="mt-1 text-xl font-semibold text-slate-100">
            {data.latency_percentiles_ms.max} ms
          </div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Decisions by Outcome</h2>
          <div className="h-56" aria-label="Decisions by outcome chart">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.decisions_by_outcome}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="outcome" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                <Bar dataKey="count" fill="#3b82f6" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Violations by Invariant</h2>
          {data.violations_by_invariant.length === 0 ? (
            <p className="py-12 text-center text-xs text-slate-500">No invariant violations recorded.</p>
          ) : (
            <div className="h-56" aria-label="Violations by invariant chart">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.violations_by_invariant}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="invariant_id" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <Bar dataKey="count" fill="#f43f5e" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </section>
      </div>

      {/* Labelled Detection Quality */}
      <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4 text-xs">
        <h2 className="mb-2 text-sm font-semibold text-slate-200">
          Detection Quality (Labelled Evaluation Dataset)
        </h2>
        {!data.detection_quality ? (
          <p className="text-slate-400">
            No labelled ground-truth evaluation samples present in selected time range.
          </p>
        ) : (
          <div className="space-y-3">
            <p className="text-slate-400">
              Computed over {data.detection_quality.labelled_sample_count} persisted labelled events.
              Positive class = <span className="font-mono text-slate-200">{data.detection_quality.positive_definition}</span>.
            </p>
            <div className="grid gap-3 sm:grid-cols-4">
              <div className="rounded border border-slate-800 bg-[#0b101b] p-3">
                <div className="text-slate-400">Precision (TP / (TP+FP))</div>
                <div className="mt-1 font-mono text-lg text-emerald-300">
                  {data.detection_quality.precision ?? 'N/A'}
                </div>
              </div>
              <div className="rounded border border-slate-800 bg-[#0b101b] p-3">
                <div className="text-slate-400">Recall (TP / (TP+FN))</div>
                <div className="mt-1 font-mono text-lg text-emerald-300">
                  {data.detection_quality.recall ?? 'N/A'}
                </div>
              </div>
              <div className="rounded border border-slate-800 bg-[#0b101b] p-3">
                <div className="text-slate-400">False Positive Rate</div>
                <div className="mt-1 font-mono text-lg text-slate-200">
                  {data.detection_quality.false_positive_rate ?? 'N/A'}
                </div>
              </div>
              <div className="rounded border border-slate-800 bg-[#0b101b] p-3">
                <div className="text-slate-400">Confusion Matrix</div>
                <div className="mt-1 font-mono text-xs text-slate-300">
                  TP={data.detection_quality.confusion_matrix.tp}, FP=
                  {data.detection_quality.confusion_matrix.fp}, TN=
                  {data.detection_quality.confusion_matrix.tn}, FN=
                  {data.detection_quality.confusion_matrix.fn}
                </div>
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Policy Comparisons */}
      <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
        <h2 className="mb-3 text-sm font-semibold text-slate-200">Policy Version Comparison</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-3">Policy</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Decisions</th>
                <th className="py-2 pr-3">ALLOW</th>
                <th className="py-2 pr-3">BLOCK</th>
                <th className="py-2 pr-3">ESCALATE</th>
                <th className="py-2 pr-3">p95 Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {data.policy_comparisons.map((pc) => (
                <tr key={pc.policy_version_id}>
                  <td className="py-2 pr-3 font-mono text-slate-200">
                    {pc.policy_id} v{pc.version}
                  </td>
                  <td className="py-2 pr-3">
                    <StatusBadge value={pc.status} />
                  </td>
                  <td className="py-2 pr-3 font-mono">{pc.total_decisions}</td>
                  <td className="py-2 pr-3 font-mono text-emerald-300">{pc.allow}</td>
                  <td className="py-2 pr-3 font-mono text-rose-300">{pc.block}</td>
                  <td className="py-2 pr-3 font-mono text-amber-300">{pc.escalate}</td>
                  <td className="py-2 pr-3 font-mono">{pc.p95_latency_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
