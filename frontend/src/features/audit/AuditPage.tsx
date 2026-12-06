import React, { useCallback, useEffect, useState } from 'react';
import { Download, Search, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../../api/client';
import { useApp } from '../../app/AppContext';
import { EmptyState, ErrorState, LoadingState, StatusBadge } from '../../components/States';
import type { AuditRecord } from '../../types/aegis';

export const AuditPage: React.FC = () => {
  const { pushToast } = useApp();
  const [records, setRecords] = useState<AuditRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');
  const [verification, setVerification] = useState<{
    valid: boolean;
    checked_count: number;
    reason: string;
    latest_hash: string | null;
    external_anchor?: {
      chain_index: number;
      anchored_at: string;
      hmac_sha256_signature: string;
      limitation_note: string;
    };
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ limit: '60' });
      if (search.trim()) params.set('search', search.trim());
      const res = await apiRequest<{ total: number; items: AuditRecord[] }>(`/audit?${params}`);
      setRecords(res.items);
      setTotal(res.total);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load audit records');
    } finally {
      setLoading(false);
    }
  }, [search]);

  useEffect(() => {
    void load();
  }, [load]);

  const verifyChain = async () => {
    try {
      const res = await apiRequest<{
        valid: boolean;
        checked_count: number;
        reason: string;
        latest_hash: string | null;
        external_anchor?: {
          chain_index: number;
          anchored_at: string;
          hmac_sha256_signature: string;
          limitation_note: string;
        };
      }>('/audit/verify', { method: 'POST' });
      setVerification(res);
      pushToast(res.valid ? 'success' : 'error', res.reason);
    } catch (e) {
      pushToast('error', e instanceof Error ? e.message : 'Verification failed');
    }
  };

  const exportAudit = async () => {
    const res = await apiRequest<unknown>('/audit/export');
    const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegis-audit-export-redacted.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Tamper-Evident Audit Trail</h1>
          <p className="text-xs text-slate-400">
            Append-only SHA-256 hash-chained records with redacted payloads ({total} records).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="search"
              aria-label="Search audit records"
              placeholder="Search actor, reason, correlation..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="rounded border border-slate-700 bg-[#111827] py-1.5 pl-8 pr-3 text-xs text-slate-100"
            />
          </div>
          <button
            type="button"
            onClick={verifyChain}
            className="inline-flex items-center gap-1.5 rounded bg-blue-600 px-3 py-1.5 font-medium text-white hover:bg-blue-500"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            Verify Hash Chain
          </button>
          <button
            type="button"
            onClick={exportAudit}
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-3 py-1.5 hover:bg-slate-700"
          >
            <Download className="h-3.5 w-3.5" />
            Export Redacted JSON
          </button>
        </div>
      </div>

      {verification && (
        <div
          role="status"
          className={`rounded-lg border p-3 text-xs ${
            verification.valid
              ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-200'
              : 'border-rose-500/40 bg-rose-950/20 text-rose-200'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="font-semibold">{verification.reason}</span>
            <StatusBadge value={verification.valid ? 'VALID' : 'INVALID'} />
          </div>
          {verification.latest_hash && (
            <div className="mt-1 font-mono text-[11px] opacity-80">
              Latest Chain Head Hash: {verification.latest_hash}
            </div>
          )}
          {verification.external_anchor && (
            <div className="mt-2 rounded border border-slate-700/60 bg-[#0b101b] p-2 text-[11px] text-slate-300">
              <div className="font-mono">
                External Anchor Sig (HMAC-SHA256, idx #{verification.external_anchor.chain_index}):{' '}
                {verification.external_anchor.hmac_sha256_signature}
              </div>
              <p className="mt-1 text-slate-400">{verification.external_anchor.limitation_note}</p>
            </div>
          )}
        </div>
      )}

      {loading ? (
        <LoadingState label="Loading audit ledger..." />
      ) : error ? (
        <ErrorState message={error} onRetry={load} />
      ) : records.length === 0 ? (
        <EmptyState title="No audit records found" description="Adjust search filter or ingest events." />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#0f1624]">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-[#0b101b] text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-3 py-2.5">#</th>
                <th className="px-3 py-2.5">Timestamp</th>
                <th className="px-3 py-2.5">Action</th>
                <th className="px-3 py-2.5">Reason</th>
                <th className="px-3 py-2.5">Actor</th>
                <th className="px-3 py-2.5">Record Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {records.map((r) => (
                <tr key={r.record_id}>
                  <td className="px-3 py-2 font-mono text-slate-400">{r.chain_index}</td>
                  <td className="px-3 py-2 text-slate-400">
                    {new Date(r.timestamp).toLocaleString()}
                  </td>
                  <td className="px-3 py-2 font-mono text-blue-300">{r.action_type}</td>
                  <td className="px-3 py-2 font-mono text-slate-200">{r.reason_code}</td>
                  <td className="px-3 py-2 font-mono text-slate-300">{r.actor_identity}</td>
                  <td className="px-3 py-2 font-mono text-[11px] text-slate-500">
                    {r.current_hash.slice(0, 18)}...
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
