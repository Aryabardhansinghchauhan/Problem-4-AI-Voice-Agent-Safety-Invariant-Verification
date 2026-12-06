export type Role = 'viewer' | 'operator' | 'policy_admin' | 'platform_admin';
export type TimeRange = '1h' | '24h' | '7d' | '30d' | 'all';
export type DecisionOutcome = 'ALLOW' | 'BLOCK' | 'ESCALATE';

export interface MetricsSummary {
  tenant_id: string;
  time_range: string;
  is_demo_data: boolean;
  total_calls: number;
  active_calls: number;
  total_events: number;
  total_decisions: number;
  allow_count: number;
  block_count: number;
  escalate_count: number;
  open_incidents: number;
  critical_incidents: number;
  events_per_second: number;
  latency_ms: {
    sample_count: number;
    p50: number;
    p95: number;
    p99: number;
    max: number;
  };
  risk_distribution: Record<string, number>;
  agents_summary: { total: number; healthy: number; degraded: number };
  runtime_telemetry: Record<string, unknown>;
}

export interface AgentItem {
  agent_id: string;
  name: string;
  version: string;
  status: string;
  environment: string;
  is_demo: boolean;
  total_calls: number;
  active_calls: number;
}

export interface CallItem {
  call_id: string;
  tenant_id: string;
  agent_id: string;
  status: string;
  risk_state: string;
  policy_version_id: string | null;
  last_sequence_no: number;
  event_count: number;
  auth_verified: boolean;
  consent_scopes: string[];
  is_demo: boolean;
  started_at: string;
  ended_at: string | null;
  duration_seconds: number | null;
  auth_state?: Record<string, unknown>;
  consent_state?: Record<string, unknown>;
}

export interface TimelineEvent {
  event_id: string;
  sequence_no: number;
  occurred_at: string;
  received_at: string;
  event_type: string;
  source: string;
  agent_id: string;
  correlation_id: string;
  payload: Record<string, unknown>;
  redaction_applied: boolean;
  decision: {
    decision_id: string;
    outcome: DecisionOutcome;
    category: string;
    reason_codes: string[];
    violated_invariants: string[];
    policy_id: string;
    policy_version: number;
    policy_version_id: string | null;
    evaluation_duration_ms: number;
    summary: string;
  } | null;
}

export interface InvariantDef {
  invariant_id: string;
  name: string;
  category: string;
  severity: string;
  description: string;
  failure_mode: string;
}

export interface DecisionItem {
  decision_id: string;
  event_id: string;
  action_id: string | null;
  call_id: string;
  agent_id: string;
  outcome: DecisionOutcome;
  category: string;
  reason_codes: string[];
  violated_invariants: string[];
  evaluated_invariants: string[];
  invariant_results: Array<{
    invariant_id: string;
    passed: boolean;
    recommended_outcome: DecisionOutcome;
    reason_code: string;
    message: string;
  }>;
  policy_id: string;
  policy_version_id: string | null;
  policy_version: number;
  evaluated_at: string;
  evaluation_duration_ms: number;
  correlation_id: string;
  advisory_signals: Array<{
    signal_id: string;
    category: string;
    severity: string;
    score: number;
    summary: string;
  }>;
  engine_version: string;
  summary: string;
}

export interface IncidentItem {
  incident_id: string;
  tenant_id: string;
  call_id: string;
  agent_id: string;
  decision_id: string;
  policy_version_id: string | null;
  severity: string;
  status: string;
  category: string;
  violated_invariants: string[];
  title: string;
  summary: string;
  assigned_to: string | null;
  correlation_id: string;
  is_demo: boolean;
  created_at: string;
  acknowledged_at: string | null;
  resolved_at: string | null;
}

export interface IncidentReconstruction {
  incident: IncidentItem & { policy_id: string; policy_version: number };
  trigger_decision: DecisionItem | null;
  timeline: Array<Record<string, unknown>>;
  missing_sequences: number[];
  uncertain_links: string[];
  notes: Array<{
    note_id: string;
    author: string;
    note_text: string;
    created_at: string;
  }>;
}

export interface PolicyVersionItem {
  policy_version_id: string;
  tenant_id: string;
  policy_id: string;
  version: number;
  status: string;
  owner: string;
  yaml_content: string;
  parsed_json: Record<string, unknown>;
  regression_summary: {
    passed: boolean;
    total: number;
    passed_count: number;
    tested_at: string;
    cases: Array<{
      case_id: string;
      description: string;
      expected: string[];
      actual: string;
      passed: boolean;
    }>;
  } | null;
  created_at: string;
  activated_at: string | null;
}

export interface ScenarioSpec {
  scenario_id: string;
  name: string;
  threat_category: string;
  severity: string;
  description: string;
  expected_outcomes: string[];
  expected_invariants: string[];
}

export interface SimulationRun {
  run_id: string;
  tenant_id: string;
  mode: string;
  seed: number;
  concurrency: number;
  events_per_case: number;
  status: string;
  total_cases: number;
  passed_cases: number;
  failed_cases: number;
  cancelled: boolean;
  started_at: string;
  completed_at: string | null;
}

export interface SimulationCase {
  case_id: string;
  scenario_id: string;
  threat_category: string;
  severity: string;
  description: string;
  expected_outcome: string;
  actual_outcome: string;
  expected_invariants: string[];
  actual_invariants: string[];
  passed: boolean;
  seed: number;
  call_id: string;
  duration_ms: number;
  trace_json: Record<string, unknown>;
}

export interface AuditRecord {
  record_id: string;
  chain_index: number;
  timestamp: string;
  tenant_id: string;
  call_id: string | null;
  agent_id: string | null;
  actor_identity: string;
  action_type: string;
  policy_version_id: string | null;
  engine_version: string;
  reason_code: string;
  correlation_id: string;
  details_redacted: Record<string, unknown>;
  previous_hash: string;
  current_hash: string;
}

export interface LiveStreamEvent {
  type: string;
  tenant_id?: string;
  call_id?: string;
  agent_id?: string;
  event_id?: string;
  event_type?: string;
  sequence_no?: number;
  outcome?: DecisionOutcome;
  category?: string;
  reason_codes?: string[];
  violated_invariants?: string[];
  decision_id?: string;
  incident_id?: string | null;
  evaluated_at?: string;
  evaluation_duration_ms?: number;
  timestamp?: string;
}
