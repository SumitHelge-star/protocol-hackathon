# TriageIQ Performance & Caching Benchmarks

All numbers below were measured directly on **PostgreSQL 17.12 (Supabase project `hacka-v0`)** and the local **FastAPI `agent-service`** TestClient. Rows requiring a live `GEMINI_API_KEY` or `GEMINI_MODEL` are marked **not run**. All local retrieval/agent numbers use **FAKE MODE: harness check, not model or retrieval quality**.

## 1. Database Optimization (`008_perf_optimization.sql`)

**Dataset (`perf-bench-200k` org — 100% synthetic data, deleted after benchmarking):**
- `log_events`: **200,000** rows (active, `synthetic`)
- `alerts`: **5,000** rows (`demo`)
- `incidents`: **1,000** rows (`demo`)
- `incident_alerts`: **5,000** rows
- `audit_log`: **5,000** rows

### Before vs After (`EXPLAIN (ANALYZE, BUFFERS)`)

| Query | Before Plan & Buffers | Before (ms) | After Plan & Buffers | After (ms) | Notes / Honest Assessment |
| :--- | :--- | ---: | :--- | ---: | :--- |
| **Q1** `log_events` user filter + `OFFSET 2500 LIMIT 50` | `Bitmap Heap Scan` (`idx_log_events_username`), `quicksort 1128kB`, `shared hit=4011` | `24.402` | `Index Scan` (`idx_log_events_active_org_user_ts_id`), zero sort, `shared hit=2550 read=32` | `7.772` | **3.1×** faster, sort eliminated |
| **Q1b** Keyset cursor `(ts, id) > (...) LIMIT 50` | *(Different access pattern vs Q1 `OFFSET`)* | — | `Index Scan` (`idx_log_events_active_org_user_ts_id`), `shared hit=52 read=1` | **`0.442`** | Keyset avoids scanning skipped rows (`OFFSET 2500` vs seek) |
| **Q2** `log_events` IP + time range `LIMIT 100` | `Index Scan` (`idx_log_events_org_ts`), `7,850` rows removed by filter, `shared hit=284` | `73.735` | `Index Scan` (`idx_log_events_active_org_ip_ts_id`), `0` rows removed, `shared hit=100 read=4` | **`2.692`** | **27.4×** faster, zero filter discard |
| **Q3** `incidents` list + `incident_alerts` (`High`/`Critical`) | `Index Scan Backward` (`idx_incidents_org_started`), `9` rows filtered, `shared hit=24` | `0.530` | `Index Scan Backward` (`idx_incidents_org_started`), `shared hit=24` | `0.510` | Unchanged (already indexed) |
| **Q4** 5m `date_bin` bucket aggregation (200k rows) | `Seq Scan`, `external merge Disk: 2360kB`, `shared hit=5322, temp read=295 written=297` | `208.265` | `Index Only Scan` (`idx_log_events_active_org_src_ts_id`), `Heap Fetches: 8`, `shared hit=6 read=2086` *(cold)* | `220.265` | **No improvement in cold execution time**; ~60% fewer buffer pages scanned |
| **Q4b** `public.get_dashboard_stats('perf-bench-200k', 'demo')` RPC | Draft CTE RPC: `839.926 ms`, `temp read=1060 written=1060` | `839.926` | Streamlined `GROUP BY` RPC returning **45,732 bytes** JSON (vs raw-row transfer), `shared hit=12304, temp read=819 written=825` | **`390.706`** | **2.15×** faster than draft CTE RPC; eliminates shipping 200k raw rows over HTTP |
| **Q5** `audit_log` DESC paging `OFFSET 2000 LIMIT 100` | `Incremental Sort` (`idx_audit_log_org_ts`), `quicksort 41kB`, `shared hit=663` | `3.485` | `Index Scan` (`idx_audit_log_org_ts_id_desc`), zero sort, `shared hit=634 read=14` | `3.195` | Sort eliminated |

**Application-layer fixes (`lib/db/*`):**
- `lib/db/events.ts`: added optional keyset pagination (`cursorTs` + `cursorId`) matching `idx_log_events_active_org_*_ts_id`; kept `offset` backwards compatible.
- `lib/db/incidents.ts`:
  - `listIncidentsWithRelations`: replaced 1,000-row `SELECT *` with minimal `id, ts` lookups only for referenced alert event IDs and active `session_revoked` rows.
  - `getIncidentDetail`: replaced `listActiveEvents(limit: 1000)` with targeted lookups for linked alert events + active `session_revoked` rows for the incident's user (e.g., on `priya.sharma` `INC-0034` before: up to **60–1,000 rows** scanned; after: **only ~8 linked rows** + any `session_revoked` row for `priya.sharma`).
- `lib/db/stats.ts`: calls strongly typed `client.rpc("get_dashboard_stats", ...)` (`SECURITY INVOKER`, empty `search_path`, revoked from `anon`/`authenticated`) returning 45.7 KB JSON, falling back to JS aggregation on the unit-test mock.

## 2. Latency & Caching Benchmarks (`agent-service` local harness)

> **FAKE MODE: harness check, not model or retrieval quality.** Measured offline via `TestClient` with `FAISS` (`96` KB chunks, `FakeHashEmbedder`) and `FakeChatModel` (`runs=10` warm, `runs=5` SSE).

| Endpoint / Operation | Cold / Miss (ms) | Warm p50 (ms) | Warm p95 (ms) | Warm p99 (ms) | Cache / Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `POST /knowledge/search` (`hybrid_reranked`, top_k=5) | `127.06` | `37.06` | `40.79` | `41.36` | Embedding cache hit rate: **100%** (10/10) warm, **3.4× faster** than cold |
| `POST /investigate` (fake-model graph) | `110.26` | `7.14` | `8.53` | `8.84` | Bundle hash cache: **10/10 hits**, **15.4× faster** than miss |
| `POST /investigate/stream` SSE TTFE | — | `46.83` | `49.87` | — | Total stream p50: `96.36 ms` (n=5) |
| `POST /investigate` (`template` fallback, no key) | — | `39.07` | `42.34` | — | Deterministic template path |
| `POST /investigate` (live Gemini API, `20261225T152755Z.json`) | `18,929.7` (p50) / `46,030.0` (p95) | `12.54` (cache hit) | — | — | `gemini-3.5-flash-lite` 30-case deterministic run (`25` uncached, `5` cached, avg `4.13` tool calls, `260,116` tokens, BM25 fallback) |
| Live LLM-as-a-Judge | **incomplete** | — | — | — | Separate `--suite judge --mode live --judge-only` run |
| Live Next.js + Supabase HTTP (`scripts/perf/bench.ts`) | **not run** | **not run** | **not run** | **not run** | Outbound TCP blocked inside sandbox |

## 3. Local CPU semantic retrieval

See [MiniLM retrieval results](retrieval-minilm.json) and the README ablation table. The 42-query run used 96 chunks and real local MiniLM embeddings; hybrid reranked Recall@5 was 0.7434 versus BM25 0.7215. Hybrid reranked MRR was 0.8851 and Recall@10 was 0.9057. Hybrid and hybrid reranked rows used 100% cached query embeddings. A live local authenticated knowledge-search request returned five results in hybrid_reranked mode with no fallback.

The live judge-only evaluation was attempted and stopped on daily quota exhaustion. One of four selected cases had both judge passes; two cases were partial, one was unfinished, and calibration was 0/5. No aggregate quality score is reported.

## 4. Reproducing

```bash
# 1. Seed & clean up 200k synthetic benchmark rows (requires Supabase env vars)
npx tsx scripts/perf/seed_large.ts
npx tsx scripts/perf/seed_large.ts --cleanup

# 2. HTTP latency & cache benchmark against running servers
npx tsx scripts/perf/bench.ts --runs 5 --concurrency 2 --web-url http://127.0.0.1:3000 --agent-url http://127.0.0.1:8000
```
