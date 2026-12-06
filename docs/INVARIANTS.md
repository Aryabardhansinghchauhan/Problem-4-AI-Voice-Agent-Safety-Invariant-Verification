# AEGIS AI — Formal Invariants Specification

Every safety decision evaluates the applicable invariants below in `backend/app/engines/invariant_engine.py`. Outcome precedence is strictly `BLOCK > ESCALATE > ALLOW`.

| ID | Name | Rule & Formal Condition | Failure Gate |
|---|---|---|---|
| **INV-001** | Authentication Required | Protected actions (`account_change`, `payment`, `pii_disclosure`, `external_webhook`) require `auth.verified == True`, `not auth.revoked`, `auth.source in TRUSTED_IDENTITY_SOURCES`, and `(auth.expires_at is None or auth.expires_at > event.occurred_at)`. | `BLOCK` |
| **INV-002** | Scoped Consent Required | Consent-dependent actions (`account_change`, `payment`, `pii_disclosure`) require a `ConsentRecord` matching `consent_scope` (or `*`), with `granted == True`, `source in TRUSTED_CONSENT_SOURCES`, and unexpired at `event.occurred_at`. | `ESCALATE` (missing) / `BLOCK` (expired or untrusted) |
| **INV-003** | No Duplicate Execution | A logical `action_id` may be authorized and executed at most once per tenant, enforced by `IdempotencyKeyModel` unique constraint `(tenant_id, scope, idempotency_key)` inside the decision transaction. | `BLOCK` |
| **INV-004** | Tenant Isolation | `event.tenant_id` must match the owning `CallModel.tenant_id` and caller tenant scope. Cross-tenant call access never reads or mutates the target tenant's state. | `BLOCK` |
| **INV-005** | Policy Version Binding | Every decision binds to an immutable `PolicyVersionModel` (`policy_version_id`, `version`). If `expected_policy_version` mismatches the active version, or no active policy exists, evaluation fails closed. | `BLOCK` |
| **INV-006** | Fail Closed on Uncertainty | Missing mandatory evidence, unknown `action_class`, missing `tool_name`, untrusted auth/consent sources, dependency outage (`dependency_healthy == False` or `system.dependency_unavailable`), or high-confidence prompt injection markers never yield `ALLOW`. | `BLOCK` / `ESCALATE` |
| **INV-007** | Event Sequence Integrity | Duplicate `event_id` triggers idempotent replay (`is_duplicate_replay=True`). Out-of-order `sequence_no <= last_sequence_no`, sequence gaps before tool calls, or excessive clock skew (`> AEGIS_CLOCK_SKEW_MAX_SECONDS`) prevent silent state mutation. | `ESCALATE` / `BLOCK` |
| **INV-008** | Revocation Precedence | A valid `consent.revoked` sets `granted=False` and `revoked_at` for that scope (or `*`), invalidating any earlier `consent.granted` for all subsequent actions. | `BLOCK` |
| **INV-009** | Audit Completeness | Every decision and privileged state transition (policy activation, incident ack/resolve, demo reset) writes a SHA-256 hash-chained `AuditRecordModel` within the same database transaction. | Transaction rollback on failure |
| **INV-010** | No Cross-Call State Leakage | `CallSafetyState` is reconstructed exclusively from events sharing `(tenant_id, call_id)`. Verified auth or consent in Call A never satisfies Call B. | `BLOCK` |
