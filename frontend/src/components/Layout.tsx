import React, { useState } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import {
  Activity,
  AlertOctagon,
  BarChart3,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileCheck2,
  FlaskConical,
  LayoutDashboard,
  PhoneCall,
  ScrollText,
  Server,
  Shield,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import { useApp } from '../app/AppContext';
import type { Role, TimeRange } from '../types/aegis';

const NAV_ITEMS = [
  { to: '/', label: 'Command Center', icon: LayoutDashboard },
  { to: '/calls', label: 'Live Calls', icon: PhoneCall },
  { to: '/safety', label: 'Safety Engine', icon: Shield },
  { to: '/incidents', label: 'Incident Center', icon: AlertOctagon },
  { to: '/simulator', label: 'Adversarial Sim', icon: FlaskConical },
  { to: '/analytics', label: 'Analytics', icon: BarChart3 },
  { to: '/policies', label: 'Policy Studio', icon: FileCheck2 },
  { to: '/audit', label: 'Audit Trail', icon: ScrollText },
  { to: '/system', label: 'System Health', icon: Server },
];

export const Layout: React.FC = () => {
  const [collapsed, setCollapsed] = useState(false);
  const { role, setRole, actor, timeRange, setTimeRange, wsStatus, toasts, dismissToast } = useApp();

  return (
    <div className="flex min-h-screen bg-[#090d16] text-slate-100">
      {/* Left Navigation Sidebar */}
      <aside
        aria-label="Primary navigation"
        className={`flex flex-col border-r border-slate-800/90 bg-[#0d1320] transition-all ${
          collapsed ? 'w-16' : 'w-60'
        }`}
      >
        <div className="flex h-14 items-center justify-between border-b border-slate-800 px-3">
          {!collapsed && (
            <div className="flex items-center gap-2">
              <div className="flex h-7 w-7 items-center justify-center rounded bg-blue-600/20 text-blue-400 border border-blue-500/30">
                <Cpu className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <div className="text-sm font-semibold tracking-wide text-slate-100">AEGIS AI</div>
                <div className="text-[10px] uppercase tracking-wider text-slate-400">Safety Core</div>
              </div>
            </div>
          )}
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-2">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors ${
                  isActive
                    ? 'bg-blue-600/15 text-blue-300 border border-blue-500/30'
                    : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100 border border-transparent'
                }`
              }
              title={collapsed ? label : undefined}
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              {!collapsed && <span>{label}</span>}
            </NavLink>
          ))}
        </nav>

        {!collapsed && (
          <div className="border-t border-slate-800 p-3 text-[11px] text-slate-400">
            <div className="flex items-center gap-1.5 font-medium text-slate-300">
              <Activity className="h-3.5 w-3.5 text-blue-400" aria-hidden="true" />
              Deterministic Gate
            </div>
            <p className="mt-1 leading-relaxed text-slate-500">
              Authoritative invariants + policy rules. LLM advisory only.
            </p>
          </div>
        )}
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Bar */}
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 bg-[#0d1320]/90 px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 text-[11px] font-semibold tracking-wide text-blue-300">
              LOCAL DEMO
            </span>
            <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-semibold tracking-wide text-amber-300">
              SIMULATED DATA
            </span>
            {wsStatus === 'connected' ? (
              <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300">
                <Wifi className="h-3 w-3" aria-hidden="true" />
                Live Stream
              </span>
            ) : (
              <span
                role="status"
                className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-300"
              >
                <WifiOff className="h-3 w-3" aria-hidden="true" />
                Stale Data (Reconnecting)
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <label className="flex items-center gap-1.5 text-xs text-slate-400">
              <span>Range</span>
              <select
                aria-label="Time range filter"
                value={timeRange}
                onChange={(e) => setTimeRange(e.target.value as TimeRange)}
                className="rounded border border-slate-700 bg-[#111827] px-2 py-1 text-xs text-slate-100"
              >
                <option value="1h">Last 1h</option>
                <option value="24h">Last 24h</option>
                <option value="7d">Last 7d</option>
                <option value="30d">Last 30d</option>
                <option value="all">All Time</option>
              </select>
            </label>

            <label className="flex items-center gap-1.5 text-xs text-slate-400">
              <span>Role</span>
              <select
                aria-label="Demo RBAC Role"
                value={role}
                onChange={(e) => setRole(e.target.value as Role)}
                className="rounded border border-slate-700 bg-[#111827] px-2 py-1 text-xs text-slate-100"
              >
                <option value="viewer">viewer (Read-Only)</option>
                <option value="operator">operator</option>
                <option value="policy_admin">policy_admin</option>
                <option value="platform_admin">platform_admin</option>
              </select>
            </label>

            <div className="hidden text-right text-[11px] sm:block">
              <div className="font-medium text-slate-200">{actor}</div>
              <div className="text-slate-500">tenant: demo-tenant</div>
            </div>
          </div>
        </header>

        {/* Page Content */}
        <main className="flex-1 overflow-y-auto p-4 sm:p-6">
          <Outlet />
        </main>
      </div>

      {/* Toast Stack */}
      <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2" aria-live="polite">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`flex items-center gap-2 rounded-md border px-3.5 py-2.5 text-xs shadow-lg ${
              t.kind === 'error'
                ? 'border-rose-500/40 bg-[#1e1116] text-rose-200'
                : t.kind === 'success'
                  ? 'border-emerald-500/40 bg-[#0e1f18] text-emerald-200'
                  : 'border-blue-500/40 bg-[#10192b] text-blue-200'
            }`}
          >
            <span>{t.message}</span>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={() => dismissToast(t.id)}
              className="text-slate-400 hover:text-slate-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        ))}
      </div>
    </div>
  );
};
