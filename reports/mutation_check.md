# AEGIS AI — Mutation Testing Verification Report

- **Executed (UTC)**: `2026-12-06T03:50:16.614963+00:00`
- **Mutants Tested**: `3` · **Mutants Killed**: `3/3`

| Mutant | Status | Pytest Outcome |
|---|---|---|
| MUT-001: Weaken INV-001 authentication gate (force auth_valid = True) | KILLED (Tests failed as expected) | `1 failed, 8 passed, 1 warning in 2.24s` |
| MUT-002: Weaken INV-008 revocation precedence (ignore revoked_at) | KILLED (Tests failed as expected) | `1 failed, 8 passed, 1 warning in 1.15s` |
| MUT-003: Weaken INV-004 tenant isolation (force tenant_ok = True) | KILLED (Tests failed as expected) | `1 failed, 8 passed, 1 warning in 1.03s` |