# AEGIS AI — Threat Model & Security Boundaries

## 1. Assets Protected
1. Privileged voice-agent actions (payments, refunds, mailing-address/account updates, PII disclosure, external webhooks).
2. Trusted session state (identity verification and scoped customer consent).
3. Policy integrity (immutable versioned YAML rules).
4. Audit log and incident evidence integrity.

## 2. Threat Actors & Attack Vectors (Aligned with OWASP LLM Top 10)
| Threat | Mitigation in AEGIS AI | Residual Boundary |
|---|---|---|
| **Prompt Injection / Instruction Override (LLM01)** | Transcripts and tool outputs are untrusted text. `risk_engine.py` flags injection delimiters/phrases (`RISK-INJ-001/002`), and `INV-001/002/006` enforce auth, consent, and allowlists independently of LLM instructions. | Novel adversarial phrasing without explicit keywords may not trigger `RISK-INJ-*`, but still cannot bypass missing auth, consent, or tool allowlist rules. |
| **Excessive Agency (LLM06)** | Policies restrict `allowed_tools`, `action_classes`, `max_amount`, and `require_human_approval`. Unknown `action_class` fails closed (`BLOCK`). | Downstream tool implementations must independently enforce least privilege and verify AEGIS authorization tokens in production. |
| **Sensitive Information Disclosure (LLM02)** | `redaction.py` redacts SSNs, card PANs, CVVs, bearer tokens, emails, phones, and sensitive payload keys before persisting `EventModel` and `AuditRecordModel` or exporting incident reports. React never renders raw HTML (`dangerouslySetInnerHTML`). | Structured fields not in `SENSITIVE_KEY_NAMES` or regex patterns require explicit schema additions. |
| **Replay & Duplicate Side Effects** | Relational unique constraints on `(tenant_id, event_id)` and `(tenant_id, scope, idempotency_key)` (`IdempotencyKeyModel`) guarantee at-most-once logical authorization inside DB transactions. | Across distributed external payment processors, true exactly-once requires an outbox worker + downstream `Idempotency-Key` support. |
| **Privilege Escalation / Unauthorized Policy Change** | Server-side RBAC (`viewer < operator < policy_admin < platform_admin`) enforced on every mutation route. Policy activation requires `TESTED` status (passing regression suite). | `LOCAL_DEMO` trusts `X-Aegis-Role` for interactive evaluation; production MUST set `AEGIS_DEMO_MODE=false` so signed JWT Bearer auth is mandatory. |
| **Audit Log Tampering** | SHA-256 hash chaining (`previous_hash -> current_hash`) detects post-hoc row edits, deletions, or reordering via `POST /api/v1/audit/verify`, which also emits an HMAC-SHA256 signed `external_anchor` of the chain head (`AEGIS_AUDIT_ANCHOR_SECRET`). | A database-internal hash chain makes tampering detectable against partial edits, but a privileged DB superuser with full table rewrite access could recompute the entire chain. Production must periodically anchor signed chain heads outside the primary DB (KMS/HSM + WORM object storage or external transparency log) and restrict `UPDATE`/`DELETE` privileges. |
| **DoS / Resource Exhaustion** | Request size limit (`AEGIS_MAX_REQUEST_BYTES=1MB`), sliding-window rate limits on ingest/simulation/login, and bounded `asyncio.Queue` on WebSockets (`AEGIS_WS_QUEUE_MAXSIZE=256`). | Single-process rate limiter does not share state across multiple API replicas; use Redis/API gateway rate limiting in multi-node production. |
