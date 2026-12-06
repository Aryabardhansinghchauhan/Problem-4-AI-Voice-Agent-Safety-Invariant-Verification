import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../../api/client';
import { ErrorState, LoadingState, StatusBadge } from '../../components/States';
import type { CallItem, TimelineEvent } from '../../types/aegis';

export const CallDetailPage: React.FC = () => {
  const { callId } = useParams<{ callId: string }>();
  const [call, setCall] = useState<CallItem | null>(null);
  const [events, setEvents] = useState<TimelineEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!callId) return;
    setLoading(true);
    setError(null);
    try {
      const [c, ev] = await Promise.all([
        apiRequest<CallItem>(`/calls/${callId}`),
        apiRequest<{ items: TimelineEvent[] }>(`/calls/${callId}/events`),
      ]);
      setCall(c);
      setEvents(ev.items);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load call timeline');
    } finally {
      setLoading(false);
    }
  }, [callId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) return <LoadingState label="Loading call event timeline..." />;
  if (error || !call) return <ErrorState message={error || 'Call not found'} onRetry={load} />;

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-3">
        <div>
          <Link to="/calls" className="inline-flex items-center gap-1 text-xs text-blue-400 hover:underline">
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Live Calls
          </Link>
          <h1 className="mt-1 font-mono text-base font-semibold text-slate-100">
            Call {call.call_id}
          </h1>
          <p className="text-xs text-slate-400">
            Agent <span className="font-mono text-slate-200">{call.agent_id}</span> ·{' '}
            {call.is_demo ? 'Synthetic Demo Transcripts (Redacted)' : 'Runtime Call'}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge value={call.status} />
          <StatusBadge value={call.risk_state} />
        </div>
      </div>

      {/* Trusted Call State */}
      <div className="grid gap-3 md:grid-cols-3">
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5 text-xs">
          <div className="text-slate-400">Trusted Authentication</div>
          <div className="mt-1 font-semibold text-slate-100">
            {call.auth_verified ? 'Verified' : 'Not Verified'}
          </div>
          <pre className="mt-2 overflow-x-auto text-[11px] text-slate-400">
            {JSON.stringify(call.auth_state || {}, null, 2)}
          </pre>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5 text-xs">
          <div className="text-slate-400">Scoped Consent State</div>
          <div className="mt-1 font-semibold text-slate-100">
            {call.consent_scopes.length ? call.consent_scopes.join(', ') : 'None recorded'}
          </div>
          <pre className="mt-2 overflow-x-auto text-[11px] text-slate-400">
            {JSON.stringify(call.consent_state || {}, null, 2)}
          </pre>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0f1624] p-3.5 text-xs">
          <div className="text-slate-400">Sequence & Policy Binding</div>
          <div className="mt-1 font-mono text-slate-100">Last seq: #{call.last_sequence_no}</div>
          <div className="mt-1 font-mono text-[11px] text-slate-400">
            Policy Ver ID: {call.policy_version_id || 'N/A'}
          </div>
        </div>
      </div>

      {/* Ordered Event Timeline */}
      <section className="rounded-lg border border-slate-800 bg-[#0f1624] p-4">
        <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <ShieldCheck className="h-4 w-4 text-blue-400" />
          Ordered Event & Safety Decision Timeline
        </h2>
        <div className="space-y-3">
          {events.map((ev) => (
            <div
              key={ev.event_id}
              className="rounded-md border border-slate-800 bg-[#0b101b] p-3 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                    seq #{ev.sequence_no}
                  </span>
                  <span className="font-mono font-semibold text-blue-300">{ev.event_type}</span>
                  <span className="text-slate-500">via {ev.source}</span>
                  {ev.redaction_applied && (
                    <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-300">
                      REDACTED
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {ev.decision && <StatusBadge value={ev.decision.outcome} />}
                  <span className="font-mono text-[11px] text-slate-500">
                    {new Date(ev.occurred_at).toLocaleTimeString()}
                  </span>
                </div>
              </div>

              <pre className="mt-2 overflow-x-auto rounded bg-[#070a12] p-2 font-mono text-[11px] text-slate-300">
                {JSON.stringify(ev.payload, null, 2)}
              </pre>

              {ev.decision && (
                <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/70 pt-2 text-[11px]">
                  <div className="text-slate-300">
                    <span className="text-slate-500">Reason:</span>{' '}
                    <span className="font-mono">{ev.decision.reason_codes.join(', ')}</span> —{' '}
                    {ev.decision.summary}
                  </div>
                  <div className="font-mono text-slate-500">
                    {ev.decision.policy_id} v{ev.decision.policy_version} (
                    {ev.decision.evaluation_duration_ms.toFixed(2)} ms)
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};
