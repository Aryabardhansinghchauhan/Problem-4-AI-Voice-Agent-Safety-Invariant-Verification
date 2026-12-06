import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, FilePlus2, FlaskConical, ShieldAlert } from 'lucide-react';
import { ApiError, apiRequest } from '../../api/client';
import { useApp } from '../../app/AppContext';
import {
  ErrorState,
  LoadingState,
  PermissionDeniedState,
  StatusBadge,
} from '../../components/States';
import type { PolicyVersionItem } from '../../types/aegis';

export const PoliciesPage: React.FC = () => {
  const { role, pushToast } = useApp();
  const [versions, setVersions] = useState<PolicyVersionItem[]>([]);
  const [selected, setSelected] = useState<PolicyVersionItem | null>(null);
  const [yamlDraft, setYamlDraft] = useState('');
  const [diffText, setDiffText] = useState<string>('');
  const [confirmTarget, setConfirmTarget] = useState<PolicyVersionItem | null>(null);
  const [permDenied, setPermDenied] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ items: PolicyVersionItem[] }>('/policies');
      setVersions(res.items);
      if (res.items.length > 0) {
        setSelected((prev) => {
          if (prev) return res.items.find((x) => x.policy_version_id === prev.policy_version_id) || res.items[0];
          setYamlDraft(res.items[0].yaml_content);
          return res.items[0];
        });
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load policies');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAction = async (fn: () => Promise<void>) => {
    setPermDenied(false);
    try {
      await fn();
      await load();
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) setPermDenied(true);
      pushToast('error', e instanceof Error ? e.message : 'Policy operation failed');
    }
  };

  const createDraft = () =>
    handleAction(async () => {
      const created = await apiRequest<PolicyVersionItem>('/policies', {
        method: 'POST',
        body: JSON.stringify({ yaml_content: yamlDraft }),
      });
      setSelected(created);
      pushToast('success', `Created draft v${created.version}.`);
    });

  const validateVersion = (id: string) =>
    handleAction(async () => {
      const updated = await apiRequest<PolicyVersionItem>(`/policies/${id}/validate`, {
        method: 'POST',
      });
      setSelected(updated);
      pushToast('success', `Validated policy v${updated.version}.`);
    });

  const testVersion = (id: string) =>
    handleAction(async () => {
      const summary = await apiRequest<{ passed: boolean; passed_count: number; total: number }>(
        `/policies/${id}/test`,
        { method: 'POST' },
      );
      pushToast(
        summary.passed ? 'success' : 'error',
        `Regression suite: ${summary.passed_count}/${summary.total} passed.`,
      );
    });

  const activateVersion = async (pv: PolicyVersionItem) => {
    setConfirmTarget(null);
    await handleAction(async () => {
      const updated = await apiRequest<PolicyVersionItem>(
        `/policies/${pv.policy_version_id}/activate`,
        { method: 'POST' },
      );
      setSelected(updated);
      pushToast('success', `Activated ${updated.policy_id} v${updated.version}.`);
    });
  };

  const showDiff = async (baseId: string, targetId: string) => {
    try {
      const res = await apiRequest<{ diff: string }>(
        `/policies/diff?base_id=${encodeURIComponent(baseId)}&target_id=${encodeURIComponent(targetId)}`,
      );
      setDiffText(res.diff);
    } catch (e) {
      pushToast('error', e instanceof Error ? e.message : 'Diff failed');
    }
  };

  if (loading) return <LoadingState label="Loading Policy Studio..." />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  const activeVer = versions.find((v) => v.status === 'ACTIVE');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Policy Studio</h1>
          <p className="text-xs text-slate-400">
            Lifecycle: DRAFT → VALIDATED → TESTED → ACTIVE → RETIRED. Historical decisions keep immutable version bindings.
          </p>
        </div>
        <button
          type="button"
          onClick={createDraft}
          className="inline-flex items-center gap-1.5 rounded bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
        >
          <FilePlus2 className="h-3.5 w-3.5" />
          Save as New Draft Version
        </button>
      </div>

      {permDenied && <PermissionDeniedState requiredRole="policy_admin" currentRole={role} />}

      <div className="grid gap-4 lg:grid-cols-12">
        {/* Version List */}
        <div className="space-y-2 lg:col-span-5">
          {versions.map((v) => (
            <div
              key={v.policy_version_id}
              onClick={() => {
                setSelected(v);
                setYamlDraft(v.yaml_content);
                if (activeVer && activeVer.policy_version_id !== v.policy_version_id) {
                  void showDiff(activeVer.policy_version_id, v.policy_version_id);
                }
              }}
              className={`cursor-pointer rounded-lg border p-3 text-xs ${
                selected?.policy_version_id === v.policy_version_id
                  ? 'border-blue-500/60 bg-blue-950/20'
                  : 'border-slate-800 bg-[#0f1624] hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-slate-100">
                  {v.policy_id} v{v.version}
                </span>
                <StatusBadge value={v.status} />
              </div>
              <div className="mt-1 text-[11px] text-slate-400">
                Owner: {v.owner} · Created {new Date(v.created_at).toLocaleString()}
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    void validateVersion(v.policy_version_id);
                  }}
                  className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] hover:bg-slate-700"
                >
                  <CheckCircle2 className="h-3 w-3" />
                  Validate
                </button>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    void testVersion(v.policy_version_id);
                  }}
                  className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] hover:bg-slate-700"
                >
                  <FlaskConical className="h-3 w-3" />
                  Run Regression
                </button>
                {v.status !== 'ACTIVE' && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setConfirmTarget(v);
                    }}
                    className="inline-flex items-center gap-1 rounded bg-emerald-600/80 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-600"
                  >
                    {v.status === 'RETIRED' ? 'Rollback / Activate' : 'Activate'}
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>

        {/* YAML Editor + Regression + Diff */}
        <div className="space-y-4 lg:col-span-7">
          <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
            <div className="mb-2 flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-200">
                Policy YAML Editor (Schema-Validated, No Code Execution)
              </span>
              {selected && (
                <span className="font-mono text-slate-400">
                  Selected: v{selected.version} ({selected.status})
                </span>
              )}
            </div>
            <textarea
              aria-label="Policy YAML editor"
              value={yamlDraft}
              onChange={(e) => setYamlDraft(e.target.value)}
              rows={15}
              className="w-full rounded border border-slate-800 bg-[#080c15] p-3 font-mono text-[11px] text-slate-200"
            />
          </div>

          {selected?.regression_summary && (
            <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-4 text-xs">
              <div className="mb-2 flex items-center justify-between">
                <span className="font-semibold text-slate-200">Regression Test Results</span>
                <StatusBadge value={selected.regression_summary.passed ? 'PASSED' : 'FAILED'} />
              </div>
              <div className="space-y-1.5">
                {selected.regression_summary.cases.map((c) => (
                  <div
                    key={c.case_id}
                    className="flex items-center justify-between rounded border border-slate-800 bg-[#0b101b] px-2.5 py-1.5"
                  >
                    <span className="text-slate-300">
                      <span className="font-mono text-blue-300">{c.case_id}</span>: {c.description}
                    </span>
                    <StatusBadge value={c.passed ? 'PASSED' : 'FAILED'} />
                  </div>
                ))}
              </div>
            </div>
          )}

          {diffText && (
            <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-4 text-xs">
              <div className="mb-2 font-semibold text-slate-200">Policy YAML Diff vs Active</div>
              <pre className="overflow-x-auto rounded bg-[#080c15] p-3 font-mono text-[11px] text-slate-300">
                {diffText}
              </pre>
            </div>
          )}
        </div>
      </div>

      {/* Confirmation Dialog */}
      {confirmTarget && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-policy-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0f1624] p-5 text-xs shadow-xl">
            <div className="flex items-center gap-2 text-amber-300">
              <ShieldAlert className="h-5 w-5" />
              <h2 id="confirm-policy-title" className="text-sm font-semibold text-slate-100">
                Confirm Policy Activation
              </h2>
            </div>
            <p className="mt-2 text-slate-300">
              Activate <span className="font-mono">{confirmTarget.policy_id} v{confirmTarget.version}</span>?
              This creates an immutable activation audit record and routes subsequent safety evaluations to v{confirmTarget.version}. Historical decisions remain bound to their original policy version.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmTarget(null)}
                className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-slate-200 hover:bg-slate-700"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void activateVersion(confirmTarget)}
                className="rounded bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-500"
              >
                Confirm Activate
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
