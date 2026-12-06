import { useEffect, useRef, useState } from 'react';
import type { LiveStreamEvent } from '../types/aegis';

export type WsStatus = 'connecting' | 'connected' | 'disconnected' | 'stale';

export function useEventStream(tenantId: string) {
  const [status, setStatus] = useState<WsStatus>('connecting');
  const [events, setEvents] = useState<LiveStreamEvent[]>([]);
  const [lastHeartbeat, setLastHeartbeat] = useState<string | null>(null);
  const retryRef = useRef<number>(1000);

  useEffect(() => {
    let active = true;
    let ws: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      if (!active) return;
      setStatus((prev) => (prev === 'disconnected' ? 'stale' : 'connecting'));
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = `${proto}//${window.location.host}/api/v1/stream/events?tenant_id=${encodeURIComponent(tenantId)}`;
      try {
        ws = new WebSocket(url);
      } catch {
        setStatus('stale');
        return;
      }

      ws.onopen = () => {
        if (!active) return;
        retryRef.current = 1000;
        setStatus('connected');
      };

      ws.onmessage = (ev) => {
        if (!active) return;
        try {
          const msg = JSON.parse(ev.data) as LiveStreamEvent;
          if (msg.type === 'heartbeat' || msg.type === 'connection_ready') {
            setLastHeartbeat(msg.timestamp || new Date().toISOString());
            setStatus('connected');
          } else if (msg.type === 'safety_event') {
            setEvents((prev) => [msg, ...prev].slice(0, 40));
          }
        } catch {
          // ignore malformed frames
        }
      };

      ws.onclose = () => {
        if (!active) return;
        setStatus('stale');
        const waitMs = Math.min(retryRef.current, 15000);
        retryRef.current = Math.min(retryRef.current * 2, 15000);
        timer = setTimeout(connect, waitMs);
      };

      ws.onerror = () => {
        if (!active) return;
        setStatus('stale');
        ws?.close();
      };
    };

    connect();
    return () => {
      active = false;
      if (timer) clearTimeout(timer);
      ws?.close();
    };
  }, [tenantId]);

  return { status, events, lastHeartbeat };
}
