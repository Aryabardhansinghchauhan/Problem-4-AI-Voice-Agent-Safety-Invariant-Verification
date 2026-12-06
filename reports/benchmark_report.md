# AEGIS AI — Measured Benchmark Report

- **Generated (UTC)**: `2026-12-06T01:56:16.584160+00:00`
- **OS / CPU**: Windows 11 · 12 logical cores (AMD64)
- **Python**: `3.13.2`
- **Database**: `sqlite+pysqlite (WAL local single-node benchmark)`
- **Process RSS Memory**: `None MB`

## 1. Pure Deterministic Safety Core (In-Memory Invariants + Policy + Advisory Risk)
- Events per repetition: `10000` (warmup `50`, repetitions `2`)
- Throughput: **17119.28 events/sec**
- Latency: p50=`0.035 ms`, p95=`0.088 ms`, p99=`0.184 ms`, max=`0.73 ms`
- Unsafe ALLOW violations: `0`

## 2. Full Persisted Safety Pipeline (Schema + State + Invariants + Policy + Hash-Chained Audit + DB Commit)
- Events per repetition: `500` (warmup `50`, repetitions `2`)
- Throughput: **86.14 events/sec**
- Latency: p50=`11.184 ms`, p95=`17.605 ms`, p99=`20.739 ms`, max=`58.615 ms`
- Error rate: `0.0` · Unsafe ALLOW violations: `0`

> Note: These measurements are from the local single-machine test environment above and are not production SLA guarantees.