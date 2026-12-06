import React, { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Check, Download, MessageSquarePlus, ShieldCheck } from 'lucide-react';
import { ApiError, apiRequest } from '../../api/client';
import { useApp } from '../../app/AppContext';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  PermissionDeniedState,
  StatusBadge,
} from '../../components/States';
import type { IncidentItem, IncidentReconstruction } from '../../types/aegis';

export const IncidentsPage: React.FC = () => {
  const { role, pushToast } = useApp();
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedId = searchParams.get('id');

  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [agentFilter, setAgentFilter] = useState('');
  const [detail, setDetail] = useState<IncidentReconstruction | null>(null);
  const [noteInput, setNoteInput] = useState('');
  const [assigneeInput, setAssigneeInput] = useState('sec-oncall');
  const [permDenied, setPermDenied] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadList = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const p = new URLSearchParams({ limit: '50' });
      if (severityFilter) p.set('severity', severityFilter);
      if (statusFilter) p.set('status', statusFilter);
      if (agentFilter.trim()) p.set('agent_id', agentFilter.trim());
      const res = await apiRequest<{ items: IncidentItem[] }>(`/incidents?${p}`);
      setIncidents(res.items);
      if (!selectedId && res.items.length > 0) {
        setSearchParams({ id: res.items[0].incident_id }, { replace: true });
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load incidents');
    } finally {
      setLoading(false);
    }
  }, [severityFilter, statusFilter, agentFilter, selectedId, setSearchParams]);

  const loadDetail = useCallback(async (id: string) => {
    try {
      const rec = await apiRequest<IncidentReconstruction>(`/incidents/${id}`);
      setDetail(rec);
    } catch (e) {
      pushToast('error', e instanceof Error ? e.message : 'Failed to load incident detail');
    }
  }, [pushToast]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (selectedId) void loadDetail(selectedId);
  }, [selectedId, loadDetail]);

  const runAction = async (action: 'acknowledge' | 'resolve' | 'notes') => {
    if (!detail) return;
    setPermDenied(false);
    try {
      if (action === 'acknowledge') {
        await apiRequest(`/incidents/${detail.incident.incident_id}/acknowledge`, {
          method: 'POST',
          body: JSON.stringify({ assigned_to: assigneeInput, note: noteInput || undefined }),
        });
        pushToast('success', 'Incident acknowledged & audit record created.');
      } else if (action === 'resolve') {
        await apiRequest(`/incidents/${detail.incident.incident_id}/resolve`, {
          method: 'POST',
          body: JSON.stringify({ note: noteInput || undefined }),
        });
        pushToast('success', 'Incident resolved & audit record created.');
      } else {
        if (!noteInput.trim()) return;
        await apiRequest(`/incidents/${detail.incident.incident_id}/notes`, {
          method: 'POST',
          body: JSON.stringify({ note: noteInput }),
        });
        pushToast('success', 'Note added.');
      }
      setNoteInput('');
      await Promise.all([loadList(), loadDetail(detail.incident.incident_id)]);
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setPermDenied(true);
      }
      pushToast('error', e instanceof Error ? e.message : 'Action failed');
    }
  };

  const handleExport = async (format: 'json' | 'markdown') => {
    if (!detail) return;
    const content = await apiRequest<unknown>(
      `/incidents/${detail.incident.incident_id}/export?format=${format}`,
    );
    const text = typeof content === 'string' ? content : JSON.stringify(content, null, 2);
    const blob = new Blob([text], {
      type: format === 'markdown' ? 'text/markdown' : 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `incident-${detail.incident.incident_id.slice(0, 8)}.${format === 'markdown' ? 'md' : 'json'}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Incident Center</h1>
          <p className="text-xs text-slate-400">
            Causal reconstruction, policy evidence, operator workflow, and redacted report export.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5"
          >
            <option value="">All severities</option>
            <option value="critical">critical</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
          </select>
          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5"
          >
            <option value="">All statuses</option>
            <option value="open">open</option>
            <option value="acknowledged">acknowledged</option>
            <option value="resolved">resolved</option>
          </select>
          <input
            type="text"
            aria-label="Filter by agent ID"
            placeholder="Agent ID..."
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
            className="rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5"
          />
        </div>
      </div>

      {permDenied && <PermissionDeniedState requiredRole="operator" currentRole={role} />}

      {loading ? (
        <LoadingState label="Loading safety incidents..." />
      ) : error ? (
        <ErrorState message={error} onRetry={loadList} />
      ) : incidents.length === 0 ? (
        <EmptyState
          title="No incidents match current filters"
          description="Safety blocks and escalations automatically create incidents here."
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-12">
          {/* List */}
          <div className="space-y-2 lg:col-span-5">
            {incidents.map((inc) => (
              <button
                key={inc.incident_id}
                type="button"
                onClick={() => setSearchParams({ id: inc.incident_id })}
                className={`w-full rounded-lg border p-3 text-left text-xs transition ${
                  selectedId === inc.incident_id
                    ? 'border-blue-500/60 bg-blue-950/20'
                    : 'border-slate-800 bg-[#0f1624] hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <StatusBadge value={inc.severity} />
                  <StatusBadge value={inc.status} />
                </div>
                <div className="mt-1.5 font-medium text-slate-100">{inc.title}</div>
                <div className="mt-1 flex justify-between font-mono text-[11px] text-slate-400">
                  <span>{inc.agent_id}</span>
                  <span>{inc.violated_invariants.join(', ') || inc.category}</span>
                </div>
              </button>
            ))}
          </div>

          {/* Detail */}
          <div className="lg:col-span-7">
            {detail ? (
              <div className="space-y-4 rounded-lg border border-slate-800 bg-[#0f1624] p-4 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-800 pb-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <StatusBadge value={detail.incident.severity} />
                      <StatusBadge value={detail.incident.status} />
                    </div>
                    <h2 className="mt-1.5 text-sm font-semibold text-slate-100">
                      {detail.incident.title}
                    </h2>
                    <p className="mt-1 text-slate-400">{detail.incident.summary}</p>
                  </div>
                  <div className="flex gap-1.5">
                    <button
                      type="button"
                      onClick={() => handleExport('markdown')}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 hover:bg-slate-700"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Redacted MD
                    </button>
                    <button
                      type="button"
                      onClick={() => handleExport('json')}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 hover:bg-slate-700"
                    >
                      <Download className="h-3.5 w-3.5" />
                      JSON
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-2 font-mono text-[11px] text-slate-300">
                  <div>Call: {detail.incident.call_id}</div>
                  <div>
                    Policy: {detail.incident.policy_id} v{detail.incident.policy_version}
                  </div>
                  <div>Correlation: {detail.incident.correlation_id}</div>
                  <div>Assigned: {detail.incident.assigned_to || 'Unassigned'}</div>
                </div>

                {/* Actions */}
                <div className="space-y-2 rounded border border-slate-800 bg-[#0b101b] p-3">
                  <div className="flex flex-wrap gap-2">
                    <input
                      type="text"
                      aria-label="Assignee"
                      value={assigneeInput}
                      onChange={(e) => setAssigneeInput(e.target.value)}
                      placeholder="Assignee"
                      className="rounded border border-slate-700 bg-[#111827] px-2.5 py-1 text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => runAction('acknowledge')}
                      className="inline-flex items-center gap-1 rounded bg-amber-600/80 px-2.5 py-1 font-medium text-white hover:bg-amber-600"
                    >
                      <Check className="h-3.5 w-3.5" />
                      Acknowledge
                    </button>
                    <button
                      type="button"
                      onClick={() => runAction('resolve')}
                      className="inline-flex items-center gap-1 rounded bg-emerald-600/80 px-2.5 py-1 font-medium text-white hover:bg-emerald-600"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Resolve
                    </button>
                  </div>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      aria-label="Operator note"
                      value={noteInput}
                      onChange={(e) => setNoteInput(e.target.value)}
                      placeholder="Add operator investigation note..."
                      className="flex-1 rounded border border-slate-700 bg-[#111827] px-2.5 py-1 text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => runAction('notes')}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 hover:bg-slate-700"
                    >
                      <MessageSquarePlus className="h-3.5 w-3.5" />
                      Add Note
                    </button>
                  </div>
                </div>

                {/* Causal Timeline */}
                <div>
                  <h3 className="mb-2 font-semibold text-slate-200">Causal Reconstruction Timeline</h3>
                  <div className="space-y-2">
                    {detail.timeline.map((item, idx) => (
                      <div
                        key={idx}
                        className={`rounded border p-2.5 ${
                          item.is_incident_trigger
                            ? 'border-rose-500/40 bg-rose-950/20'
                            : item.kind === 'missing_event_gap'
                              ? 'border-amber-500/40 bg-amber-950/20'
                              : 'border-slate-800 bg-[#0b101b]'
                        }`}
                      >
                        {item.kind === 'missing_event_gap' ? (
                          <div className="text-amber-300">
                            [Missing Event Gap seq #{String(item.sequence_no)}] {String(item.message)}
                          </div>
                        ) : (
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-slate-200">
                              seq #{String(item.sequence_no)} · {String(item.event_type)} ({String(item.source)})
                            </span>
                            {Boolean(item.decision_outcome) && (
                              <StatusBadge value={String(item.decision_outcome)} />
                            )}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>

                {detail.notes.length > 0 && (
                  <div>
                    <h3 className="mb-2 font-semibold text-slate-200">Operator Notes</h3>
                    <div className="space-y-1.5">
                      {detail.notes.map((n) => (
                        <div key={n.note_id} className="rounded border border-slate-800 bg-[#0b101b] p-2">
                          <span className="font-mono text-slate-400">{n.author}: </span>
                          <span className="text-slate-200">{n.note_text}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <EmptyState title="Select an incident" description="Choose an incident from the left list." />
            )}
          </div>
        </div>
      )}
    </div>
  );
};
