import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { setApiAuthConfig } from '../api/client';
import { useEventStream, type WsStatus } from '../hooks/useEventStream';
import type { LiveStreamEvent, Role, TimeRange } from '../types/aegis';

export interface ToastItem {
  id: string;
  kind: 'success' | 'error' | 'info';
  message: string;
}

interface AppContextValue {
  role: Role;
  setRole: (r: Role) => void;
  actor: string;
  tenantId: string;
  timeRange: TimeRange;
  setTimeRange: (t: TimeRange) => void;
  wsStatus: WsStatus;
  liveEvents: LiveStreamEvent[];
  lastHeartbeat: string | null;
  toasts: ToastItem[];
  pushToast: (kind: ToastItem['kind'], message: string) => void;
  dismissToast: (id: string) => void;
}

const ROLE_ACTORS: Record<Role, string> = {
  viewer: 'maya.lin@demo.aegis.local',
  operator: 'alex.rivera@demo.aegis.local',
  policy_admin: 'priya.nair@demo.aegis.local',
  platform_admin: 'jordan.vance@demo.aegis.local',
};

const AppContext = createContext<AppContextValue | null>(null);

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [role, setRoleState] = useState<Role>('operator');
  const [timeRange, setTimeRange] = useState<TimeRange>('24h');
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const tenantId = 'demo-tenant';
  const actor = ROLE_ACTORS[role];

  useEffect(() => {
    setApiAuthConfig({ role, actor, tenantId });
  }, [role, actor, tenantId]);

  const setRole = useCallback((r: Role) => {
    setRoleState(r);
  }, []);

  const { status: wsStatus, events: liveEvents, lastHeartbeat } = useEventStream(tenantId);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback((kind: ToastItem['kind'], message: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev, { id, kind, message }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  return (
    <AppContext.Provider
      value={{
        role,
        setRole,
        actor,
        tenantId,
        timeRange,
        setTimeRange,
        wsStatus,
        liveEvents,
        lastHeartbeat,
        toasts,
        pushToast,
        dismissToast,
      }}
    >
      {children}
    </AppContext.Provider>
  );
};

export function useApp() {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp must be used inside AppProvider');
  return ctx;
}
