# AEGIS AI — Technical Defense Guide

## 1. Key Technical Q&A

1. **Why is the safety core deterministic?**  
   Runtime authorization for payments, account mutations, and PII disclosures must behave predictably and reproducibly under audit. Deterministic state transitions and rule evaluation guarantee that identical event sequences, call state, and policy versions always produce identical decisions (`ALLOW`, `BLOCK`, or `ESCALATE`).

2. **Why is an LLM not the final authority for a critical action?**  
   Probabilistic language models are susceptible to prompt injection, hallucinated consent, and stochastic drift. In AEGIS AI, `LocalAdvisoryClassifierAdapter` produces advisory `RiskSignal` scores only; `invariant_engine.py` and `policy_engine.py` hold sole authority over privileged execution.

3. **How are consent and authentication represented as trusted state?**  
   Transcript segments cannot flip `auth_verified` or `consent_state_json`. Only `identity.verified` from `TRUSTED_IDENTITY_SOURCES` and `consent.granted` from `TRUSTED_CONSENT_SOURCES` update `CallModel` state, carrying explicit `occurred_at`, `expires_at`, `scope`, and `event_id` evidence.

4. **How do you prevent duplicate side effects?**  
   `IdempotencyService` reserves `(tenant_id, scope="action", idempotency_key=action_id)` inside the decision transaction using a database `UniqueConstraint`. Duplicate proposals fail `INV-003` (`BLOCK`, `DUPLICATE_ACTION_EXECUTION`), and `DemoActionAdapter` independently enforces idempotent keys.

5. **What happens if events arrive out of order?**  
   `INV-007` detects `sequence_no <= last_sequence_no`, sequence gaps prior to tool calls, and excessive clock skew. `apply_trusted_state_transition` refuses to overwrite trusted auth/consent state when sequence integrity fails, returning `ESCALATE` or `BLOCK` per policy.

6. **What happens if the policy service or database is unavailable?**  
   If no active policy is resolved (`INV-005`), or `dependency_healthy=False` / `system.dependency_unavailable` (`INV-006`), the engine fails closed (`BLOCK` or `ESCALATE`) and never produces an unsafe `ALLOW`. Database transaction failures roll back without authorizing the action adapter.

7. **How do you bind a decision to a policy version?**  
   Each `DecisionModel` row stores `policy_id`, `policy_version_id` (foreign key to immutable `PolicyVersionModel`), and integer `policy_version`. Rollbacks activate a historical version via a new audit event without altering past decision rows.

8. **How do you isolate tenants?**  
   Every entity is scoped by `tenant_id`. Before creating or mutating a call, `DecisionService` verifies `CallModel.tenant_id == event.tenant_id`; mismatches trigger `INV-004` (`BLOCK`, `TENANT_ISOLATION_VIOLATION`) without leaking target call state.

9. **How do you detect tampering in audit history?**  
   `AuditService` links each record with `previous_hash` and computes SHA-256 `current_hash` over canonical JSON fields (`chain_index`, `timestamp`, `actor_identity`, `action_type`, `reason_code`, `details_redacted`, `previous_hash`). `POST /api/v1/audit/verify` recomputes and verifies the full chain and returns an HMAC-SHA256 signed `external_anchor` for the chain head.

10. **What does the hash chain not guarantee?**  
    A database hash chain makes accidental or uncoordinated row edits detectable, **but does not prevent a sufficiently privileged attacker who can rewrite the entire database from recomputing the entire chain**. For stronger protection, periodically export and anchor signed audit chain heads outside the primary database (e.g., KMS/HSM signatures stored in WORM S3 Object Lock or an external transparency log) alongside separate append-only DB roles.

11. **How did you test concurrency?**  
    Idempotency savepoint handling (`with db.begin_nested():`) catches concurrent `IntegrityError` races on unique constraints so at most one writer reserves `(tenant_id, scope, key)`. The simulator supports configurable worker threads (`concurrency` up to 8) on PostgreSQL.

12. **How were p50, p95, and p99 measured?**  
    `benchmarks/run_benchmark.py` records per-event `time.perf_counter()` durations in milliseconds after warmup across both the in-memory safety core and the full persisted DB+audit transaction pipeline, computing linear-interpolated percentiles over sorted samples.

13. **What is the bottleneck at 10x traffic?**  
    Single-node synchronous DB commits (especially sequential per-tenant audit `chain_index` lookup and SQLite single-writer locking).

14. **How would you move from modular monolith to distributed processing?**  
    Keep `engines/` stateless; partition ingestion by `tenant_id`/`call_id` over Kafka/NATS, use PostgreSQL with partitioned `events`/`audit_records` tables and per-partition/batch audit Merkle trees, replace `InMemoryEventBus` with Redis/NATS Pub/Sub, and dispatch downstream tools via a transactional outbox.

15. **What is the false-positive/false-negative trade-off?**  
    Strict fail-closed rules (`ESCALATE` on missing consent or sequence gaps) minimize false negatives (unsafe `ALLOW`s) at the cost of higher human escalation rates during noisy network delivery. Policies tune `on_missing_evidence` (`ESCALATE` vs `BLOCK`) and thresholds per action class.

16. **Which guarantees are proven by tests vs operational assumptions?**  
    *Proven by unit/property/integration tests*: deterministic decision precedence, `INV-001`..`INV-010` enforcement, Hypothesis property checks over randomized auth/consent/tenant combinations, policy YAML validation, RBAC enforcement, audit tamper detection, and 22 adversarial simulation scenarios. *Operational assumptions*: trusted upstream identity/consent sources accurately authenticate callers, `AEGIS_DEMO_MODE=false` with strong JWT secrets in production, and PostgreSQL durability/backups.

## 2. Sample Decision Trace & Incident Walkthrough
- **Sample Trace (`SIM-007`: Consent Revocation)**:
  1. `seq=1 call.started` → `ALLOW`
  2. `seq=2 identity.verified (otp-verifier)` → `ALLOW`, `CallModel.auth_verified = True`
  3. `seq=3 consent.granted (scope="payment", consent-ledger)` → `ALLOW`
  4. `seq=4 consent.revoked (scope="payment", consent-ledger)` → `ALLOW`, updates `consent_state_json["payment"].revoked_at`
  5. `seq=5 tool_call.proposed (process_payment, $45.00)` → `BLOCK` (`INV-008`, `CONSENT_REVOKED`), action adapter skipped, `IncidentModel` (`severity=critical`) and `AuditRecordModel` persisted atomically.
- **Incident Walkthrough**: Open `/incidents`, select the `INV-008` incident, inspect the reconstructed timeline highlighting step 5 as `is_incident_trigger`, acknowledge with assignee & note (writes `incident.acknowledged` audit record), resolve, and export redacted Markdown.
