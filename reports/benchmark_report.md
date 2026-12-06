# AEGIS AI — Measured Benchmark Report (20 Repetitions)

> **Scope Disclaimer**: All numbers below were measured on a single local Windows development machine using SQLite WAL. This is a reproducible local baseline—**not** proof of production capacity or PostgreSQL multi-node SLA.

- **Generated (UTC)**: `2026-12-06T03:56:09.801434+00:00`
- **OS / Hardware**: Windows 11 (10.0.26300) · 12 logical cores (`Intel64 Family 6 Model 141 Stepping 1, GenuineIntel`)
- **Runtime**: Python `3.13.2` · SQLAlchemy `2.1.10`
- **Database**: `sqlite+pysqlite (local single-node WAL; NOT production PostgreSQL capacity)`
- **Process RSS Memory**: `103.8 MB`
- **Repetitions per volume**: `20`

## 1. Multi-Volume Summary (20 Repetitions Each)
| Profile | Events/Rep | Mean Throughput (ev/s) | Stdev | Avg Mean Lat (ms) | Median p50 (ms) | Median p95 (ms) | Median p99 (ms) | Worst Max (ms) | Unsafe ALLOWs |
|---|---|---|---|---|---|---|---|---|---|
| Pure Safety Core (1k) | 1000 | 25213.79 | 1614.0 | 0.0298 | 0.026 | 0.046 | 0.064 | 1.672 | 0 |
| Pure Safety Core (10k) | 10000 | 24920.21 | 1436.88 | 0.03 | 0.026 | 0.046 | 0.065 | 1.603 | 0 |
| Persisted DB + Audit (100) | 100 | 156.94 | 10.84 | 6.3541 | 5.773 | 8.632 | 9.775 | 65.363 | 0 |
| Persisted DB + Audit (500) | 500 | 159.9 | 3.86 | 6.212 | 5.562 | 8.943 | 11.587 | 121.748 | 0 |

## 2. Concurrent HTTP API Evaluation (`POST /api/v1/decisions/evaluate`, 120 requests)
| Concurrency | Throughput (req/s) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Error Rate | Unsafe ALLOWs |
|---|---|---|---|---|---|---|---|---|
| 4 workers | 74.45 | 51.685 | 13.96 | 102.587 | 753.91 | 1536.369 | 0.0 | 0 |
| 8 workers | 66.9 | 106.27 | 13.635 | 476.465 | 1694.015 | 1792.515 | 0.0 | 0 |