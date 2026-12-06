import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AppProvider } from '../app/AppContext';
import { AppRoutes } from '../App';

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('AEGIS AI Frontend Workflows', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  function renderWithRoute(initialPath = '/') {
    return render(
      <AppProvider>
        <MemoryRouter initialEntries={[initialPath]}>
          <AppRoutes />
        </MemoryRouter>
      </AppProvider>,
    );
  }

  it('renders Command Center with API-backed KPIs, demo badge, and stale WS indicator', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/metrics/summary')) {
        return jsonResponse({
          tenant_id: 'demo-tenant',
          time_range: '24h',
          is_demo_data: true,
          total_calls: 6,
          active_calls: 2,
          total_events: 28,
          total_decisions: 28,
          allow_count: 24,
          block_count: 3,
          escalate_count: 1,
          open_incidents: 4,
          critical_incidents: 3,
          events_per_second: 4.5,
          latency_ms: { sample_count: 28, p50: 1.2, p95: 2.8, p99: 3.1, max: 3.5 },
          risk_distribution: { low: 2, medium: 0, high: 1, critical: 3 },
          agents_summary: { total: 3, healthy: 2, degraded: 1 },
          runtime_telemetry: {},
        });
      }
      if (url.includes('/agents')) return jsonResponse({ items: [] });
      if (url.includes('/incidents')) return jsonResponse({ items: [] });
      if (url.includes('/decisions')) return jsonResponse({ items: [] });
      if (url.includes('/health')) return jsonResponse({ status: 'healthy' });
      return jsonResponse({});
    });

    renderWithRoute('/');

    expect(await screen.findByText('Command Center')).toBeInTheDocument();
    expect(screen.getByText('SIMULATED DATA')).toBeInTheDocument();
    expect(screen.getByText('DEMO SEED DATA')).toBeInTheDocument();
    expect(await screen.findByText('Stale Data (Reconnecting)')).toBeInTheDocument();
    expect(screen.getByText('6')).toBeInTheDocument();
  });

  it('shows error state with retry when API fails', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse({ error: { code: 'DB_DOWN', message: 'Database unreachable' } }, 503),
    );
    renderWithRoute('/calls');
    expect(await screen.findByText('Request failed')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Retry/i })).toBeInTheDocument();
  });

  it('executes adversarial simulator and renders invariant results', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/simulations/catalog')) {
        return jsonResponse({
          items: [
            {
              scenario_id: 'SIM-006',
              name: 'Missing Consent',
              threat_category: 'missing_consent',
              severity: 'high',
              description: 'Missing consent test',
              expected_outcomes: ['ESCALATE'],
              expected_invariants: ['INV-002'],
            },
          ],
        });
      }
      if (url.endsWith('/simulations') && init?.method === 'POST') {
        return jsonResponse({
          run: {
            run_id: 'run-1234-5678',
            tenant_id: 'demo-tenant',
            mode: 'suite',
            seed: 42,
            concurrency: 1,
            events_per_case: 5,
            status: 'completed',
            total_cases: 1,
            passed_cases: 1,
            failed_cases: 0,
            cancelled: false,
            started_at: '2026-06-01T10:00:00Z',
            completed_at: '2026-06-01T10:00:01Z',
          },
          cases: [
            {
              case_id: 'case-1',
              scenario_id: 'SIM-006',
              threat_category: 'missing_consent',
              severity: 'high',
              description: 'Missing consent test',
              expected_outcome: 'ESCALATE',
              actual_outcome: 'ESCALATE',
              expected_invariants: ['INV-002'],
              actual_invariants: ['INV-002'],
              passed: true,
              seed: 42,
              call_id: 'call-1',
              duration_ms: 1.45,
              trace_json: {},
            },
          ],
        });
      }
      return jsonResponse({ items: [] });
    });

    renderWithRoute('/simulator');
    const runBtn = await screen.findByRole('button', { name: /Run Simulation/i });
    fireEvent.click(runBtn);

    expect(await screen.findByText('PASSED')).toBeInTheDocument();
    expect(screen.getByText('INV-002')).toBeInTheDocument();
  });

  it('requires confirmation dialog to activate policy and handles RBAC 403', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/policies') && !init?.method) {
        return jsonResponse({
          items: [
            {
              policy_version_id: 'pv-2',
              tenant_id: 'demo-tenant',
              policy_id: 'protected_action_policy',
              version: 2,
              status: 'TESTED',
              owner: 'priya',
              yaml_content: 'policy_id: protected_action_policy',
              parsed_json: {},
              regression_summary: null,
              created_at: '2026-06-01T10:00:00Z',
              activated_at: null,
            },
          ],
        });
      }
      if (url.includes('/activate')) {
        return jsonResponse(
          { error: { code: 'PERMISSION_DENIED', message: 'Role lacks policy_admin' } },
          403,
        );
      }
      return jsonResponse({});
    });

    renderWithRoute('/policies');
    const actBtn = await screen.findByRole('button', { name: /^Activate$/i });
    fireEvent.click(actBtn);

    expect(await screen.findByText('Confirm Policy Activation')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Confirm Activate/i }));

    await waitFor(() => {
      expect(screen.getByText('Permission Denied (RBAC Enforced)')).toBeInTheDocument();
    });
  });

  it('acknowledges incident in Incident Center', async () => {
    let incStatus = 'open';
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/acknowledge') && init?.method === 'POST') {
        incStatus = 'acknowledged';
        return jsonResponse({ status: 'acknowledged' });
      }
      if (url.includes('/incidents/inc-1')) {
        return jsonResponse({
          incident: {
            incident_id: 'inc-1',
            tenant_id: 'demo-tenant',
            call_id: 'call-1',
            agent_id: 'voice-concierge-01',
            decision_id: 'dec-1',
            policy_version_id: 'pv-1',
            policy_id: 'protected_action_policy',
            policy_version: 1,
            severity: 'critical',
            status: incStatus,
            category: 'INV-001',
            violated_invariants: ['INV-001'],
            title: 'BLOCK: AUTH_MISSING_OR_UNVERIFIED',
            summary: 'Auth missing',
            assigned_to: 'sec-oncall',
            correlation_id: 'corr-1',
            is_demo: true,
            created_at: '2026-06-01T10:00:00Z',
            acknowledged_at: null,
            resolved_at: null,
          },
          trigger_decision: null,
          timeline: [],
          missing_sequences: [],
          uncertain_links: [],
          notes: [],
        });
      }
      if (url.includes('/incidents')) {
        return jsonResponse({
          items: [
            {
              incident_id: 'inc-1',
              tenant_id: 'demo-tenant',
              call_id: 'call-1',
              agent_id: 'voice-concierge-01',
              decision_id: 'dec-1',
              policy_version_id: 'pv-1',
              severity: 'critical',
              status: incStatus,
              category: 'INV-001',
              violated_invariants: ['INV-001'],
              title: 'BLOCK: AUTH_MISSING_OR_UNVERIFIED',
              summary: 'Auth missing',
              assigned_to: null,
              correlation_id: 'corr-1',
              is_demo: true,
              created_at: '2026-06-01T10:00:00Z',
              acknowledged_at: null,
              resolved_at: null,
            },
          ],
        });
      }
      return jsonResponse({});
    });

    renderWithRoute('/incidents?id=inc-1');
    const ackBtn = await screen.findByRole('button', { name: /Acknowledge/i });
    fireEvent.click(ackBtn);

    await waitFor(() => {
      expect(screen.getAllByText('acknowledged').length).toBeGreaterThan(0);
    });
  });
});
