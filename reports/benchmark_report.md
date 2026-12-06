# AEGIS AI — Measured Benchmark Report

- **Generated (UTC)**: `2026-12-06T02:22:58.849754+00:00`
- **OS / CPU**: Windows 11 (10.0.26300) · 12 logical cores (`Intel64 Family 6 Model 141 Stepping 1, GenuineIntel`)
- **Runtime**: Python `3.13.2` · SQLAlchemy `2.1.10`
- **Database**: `sqlite+pysqlite (WAL journal_mode, synchronous=NORMAL/default, single-node)`
- **Measured Process RSS Memory**: `69.85 MB`
- **Repetitions**: `5` (warmup `100` events per repetition)

## 1. Pure Deterministic Safety Core (10,000 events/rep)
- **Mean Throughput**: **17876.73 events/sec** (stdev `769.99`, range `16648.15`–`18589.18`)
- **Median Latency across 5 reps**: p50=`0.034 ms`, p95=`0.076 ms`, p99=`0.156 ms`, worst max=`1.362 ms`
- **Unsafe ALLOW violations**: `0`

| Rep | Events | Throughput (ev/s) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | RSS (MB) |
|---|---|---|---|---|---|---|---|
| 1 | 10000 | 17654.24 | 0.035 | 0.076 | 0.165 | 0.578 | 61.26 |
| 2 | 10000 | 18119.06 | 0.034 | 0.078 | 0.156 | 0.519 | 61.41 |
| 3 | 10000 | 18589.18 | 0.034 | 0.071 | 0.153 | 0.584 | 61.41 |
| 4 | 10000 | 16648.15 | 0.036 | 0.085 | 0.168 | 0.563 | 61.43 |
| 5 | 10000 | 18373.01 | 0.031 | 0.074 | 0.151 | 1.362 | 61.45 |

## 2. Full Persisted Safety Pipeline (500 events/rep, DB Commit + SHA-256 Audit)
- **Mean Throughput**: **102.37 events/sec** (stdev `3.2`, range `99.14`–`106.01`)
- **Median Latency across 5 reps**: p50=`9.183 ms`, p95=`14.933 ms`, p99=`19.811 ms`, worst max=`203.428 ms`
- **Unsafe ALLOW violations**: `0`

| Rep | Events | Throughput (ev/s) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Error Rate | RSS (MB) |
|---|---|---|---|---|---|---|---|---|
| 1 | 500 | 99.67 | 9.694 | 14.933 | 19.277 | 31.364 | 0.0 | 66.08 |
| 2 | 500 | 105.44 | 8.902 | 14.788 | 18.73 | 44.583 | 0.0 | 67.15 |
| 3 | 500 | 106.01 | 8.592 | 14.877 | 19.811 | 58.166 | 0.0 | 67.71 |
| 4 | 500 | 99.14 | 9.183 | 15.489 | 21.277 | 203.428 | 0.0 | 68.89 |
| 5 | 500 | 101.6 | 9.191 | 16.137 | 19.922 | 43.888 | 0.0 | 69.84 |

> Note: All metrics above were measured directly on this local host environment via `benchmarks/run_benchmark.py` and do not represent production multi-node SLAs.