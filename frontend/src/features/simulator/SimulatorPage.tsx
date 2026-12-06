import React, { useCallback, useEffect, useState } from 'react';
import { Download, Play, RotateCcw, StopCircle } from 'lucide-react';
import { ApiError, apiRequest } from '../../api/client';
import { useApp } from '../../app/AppContext';
import {
  ErrorState,
  LoadingState,
  PermissionDeniedState,
  StatusBadge,
} from '../../components/States';
import type { ScenarioSpec, SimulationCase, SimulationRun } from '../../types/aegis';

export const SimulatorPage: React.FC = () => {
  const { role, pushToast } = useApp();
  const [catalog, setCatalog] = useState<ScenarioSpec[]>([]);
  const [runs, setRuns] = useState<SimulationRun[]>([]);
  const [selectedScenario, setSelectedScenario] = useState<string>('ALL');
  const [seed, setSeed] = useState<number>(42);
  const [concurrency, setConcurrency] = useState<number>(1);
  const [eventsPerCase, setEventsPerCase] = useState<number>(5);
  const [activeRun, setActiveRun] = useState<SimulationRun | null>(null);
  const [cases, setCases] = useState<SimulationCase[]>([]);
  const [running, setRunning] = useState(false);
  const [permDenied, setPermDenied] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [catRes, runsRes] = await Promise.all([
        apiRequest<{ items: ScenarioSpec[] }>('/simulations/catalog'),
        apiRequest<{ items: SimulationRun[] }>('/simulations'),
      ]);
      setCatalog(catRes.items);
      setRuns(runsRes.items);
      if (runsRes.items.length > 0) {
        const detail = await apiRequest<{ run: SimulationRun; cases: SimulationCase[] }>(
          `/simulations/${runsRes.items[0].run_id}`,
        );
        setActiveRun((prev) => prev ?? detail.run);
        setCases((prev) => (prev.length > 0 ? prev : detail.cases));
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load simulator');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const executeRun = async (overrideSeed?: number) => {
    setRunning(true);
    setPermDenied(false);
    const chosenSeed = overrideSeed ?? seed;
    try {
      const res = await apiRequest<{ run: SimulationRun; cases: SimulationCase[] }>('/simulations', {
        method: 'POST',
        body: JSON.stringify({
          scenario_ids: selectedScenario === 'ALL' ? null : [selectedScenario],
          seed: chosenSeed,
          concurrency,
          events_per_case: eventsPerCase,
        }),
      });
      setActiveRun(res.run);
      setCases(res.cases);
      pushToast(
        res.run.failed_cases === 0 ? 'success' : 'error',
        `Simulation ${res.run.run_id.slice(0, 8)}: ${res.run.passed_cases}/${res.run.total_cases} scenarios passed (seed=${chosenSeed}).`,
      );
      const runsRes = await apiRequest<{ items: SimulationRun[] }>('/simulations');
      setRuns(runsRes.items);
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) setPermDenied(true);
      pushToast('error', e instanceof Error ? e.message : 'Simulation failed');
    } finally {
      setRunning(false);
    }
  };

  const cancelRun = async () => {
    if (!activeRun) return;
    try {
      const updated = await apiRequest<SimulationRun>(`/simulations/${activeRun.run_id}/cancel`, {
        method: 'POST',
      });
      setActiveRun(updated);
      pushToast('info', 'Simulation cancellation requested.');
    } catch (e) {
      pushToast('error', e instanceof Error ? e.message : 'Cancel failed');
    }
  };

  const exportResults = () => {
    if (!activeRun) return;
    const blob = new Blob([JSON.stringify({ run: activeRun, cases }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegis-sim-${activeRun.run_id.slice(0, 8)}-seed-${activeRun.seed}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading) return <LoadingState label="Loading Adversarial Scenario Simulator..." />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold text-slate-100">Adversarial Scenario Simulator</h1>
        <p className="text-xs text-slate-400">
          Exercises the real backend DecisionService, InvariantEngine, PolicyEngine, and AuditService with deterministic seeds.
        </p>
      </div>

      {permDenied && <PermissionDeniedState requiredRole="operator" currentRole={role} />}

      {/* Controls */}
      <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
        <div className="grid gap-3 md:grid-cols-5">
          <label className="text-xs md:col-span-2">
            <span className="mb-1 block text-slate-400">Scenario or Suite</span>
            <select
              aria-label="Select scenario or suite"
              value={selectedScenario}
              onChange={(e) => setSelectedScenario(e.target.value)}
              className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-xs text-slate-100"
            >
              <option value="ALL">Full Adversarial Suite ({catalog.length} Scenarios)</option>
              {catalog.map((s) => (
                <option key={s.scenario_id} value={s.scenario_id}>
                  {s.scenario_id}: {s.name} ({s.threat_category})
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs">
            <span className="mb-1 block text-slate-400">Random Seed</span>
            <input
              type="number"
              aria-label="Random seed"
              value={seed}
              onChange={(e) => setSeed(Number(e.target.value) || 0)}
              className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-xs text-slate-100"
            />
          </label>
          <label className="text-xs">
            <span className="mb-1 block text-slate-400">Concurrency</span>
            <input
              type="number"
              min={1}
              max={8}
              aria-label="Concurrency"
              value={concurrency}
              onChange={(e) => setConcurrency(Math.max(1, Math.min(8, Number(e.target.value) || 1)))}
              className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-xs text-slate-100"
            />
          </label>
          <label className="text-xs">
            <span className="mb-1 block text-slate-400">Burst Events / Case</span>
            <input
              type="number"
              min={1}
              max={200}
              aria-label="Events per case"
              value={eventsPerCase}
              onChange={(e) => setEventsPerCase(Math.max(1, Math.min(200, Number(e.target.value) || 5)))}
              className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-xs text-slate-100"
            />
          </label>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
          <button
            type="button"
            disabled={running}
            onClick={() => executeRun()}
            className="inline-flex items-center gap-1.5 rounded bg-blue-600 px-3.5 py-1.5 font-medium text-white hover:bg-blue-500 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {running ? 'Running Engine...' : 'Run Simulation'}
          </button>
          {activeRun && (
            <>
              <button
                type="button"
                disabled={running}
                onClick={() => executeRun(activeRun.seed)}
                className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-3 py-1.5 hover:bg-slate-700"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Replay Seed ({activeRun.seed})
              </button>
              <button
                type="button"
                onClick={cancelRun}
                className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-3 py-1.5 hover:bg-slate-700"
              >
                <StopCircle className="h-3.5 w-3.5" />
                Cancel Run
              </button>
              <button
                type="button"
                onClick={exportResults}
                className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-3 py-1.5 hover:bg-slate-700"
              >
                <Download className="h-3.5 w-3.5" />
                Export Results
              </button>
            </>
          )}
        </div>
      </section>

      {/* Active Run Summary & Cases */}
      {activeRun && (
        <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <span>Run {activeRun.run_id.slice(0, 8)}</span>
              <StatusBadge value={activeRun.status} />
            </div>
            <div className="font-mono text-xs text-slate-300">
              Passed: {activeRun.passed_cases}/{activeRun.total_cases} · Seed: {activeRun.seed}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Scenario</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3">Expected</th>
                  <th className="py-2 pr-3">Actual</th>
                  <th className="py-2 pr-3">Invariants</th>
                  <th className="py-2 pr-3">Result</th>
                  <th className="py-2 pr-3">Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {cases.map((c) => (
                  <tr key={c.case_id}>
                    <td className="py-2 pr-3">
                      <div className="font-mono font-semibold text-blue-300">{c.scenario_id}</div>
                      <div className="text-[11px] text-slate-400">{c.description}</div>
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">
                      {c.threat_category}
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">
                      {c.expected_outcome}
                    </td>
                    <td className="py-2 pr-3">
                      <StatusBadge value={c.actual_outcome} />
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">
                      {c.actual_invariants.join(', ') || '—'}
                    </td>
                    <td className="py-2 pr-3">
                      <StatusBadge value={c.passed ? 'PASSED' : 'FAILED'} />
                    </td>
                    <td className="py-2 pr-3 font-mono text-slate-400">
                      {c.duration_ms.toFixed(2)} ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Historical Runs */}
      {runs.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
          <h2 className="mb-2 text-sm font-semibold text-slate-200">Persisted Simulation Runs</h2>
          <div className="flex flex-wrap gap-2">
            {runs.slice(0, 8).map((r) => (
              <button
                key={r.run_id}
                type="button"
                onClick={async () => {
                  const det = await apiRequest<{ run: SimulationRun; cases: SimulationCase[] }>(
                    `/simulations/${r.run_id}`,
                  );
                  setActiveRun(det.run);
                  setCases(det.cases);
                }}
                className="rounded border border-slate-700 bg-[#0b101b] px-3 py-1.5 text-left text-xs hover:border-blue-500/50"
              >
                <div className="font-mono text-slate-200">
                  {r.run_id.slice(0, 8)} (seed {r.seed})
                </div>
                <div className="text-[11px] text-slate-400">
                  {r.passed_cases}/{r.total_cases} passed · {r.status}
                </div>
              </button>
            ))}
          </div>
        </section>
      )}
    </div>
  );
};
