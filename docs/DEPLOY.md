# TriageIQ Deployment Guide (Files Only — Not Yet Deployed)

Recommended configuration order: **Supabase → Render (optional) → Vercel → Verification**.

## Prerequisites (Tested Versions)

| Tool | Required | Tested Version | Notes |
| :--- | :--- | :--- | :--- |
| Node.js | `>= 20.0.0` | `v24.19.0` | Canonical runtime for Next.js 16 & scripts |
| npm | `>= 10.0.0` | `12.0.2` | Canonical package manager (`package-lock.json`) |
| Python | `>= 3.12` | `3.12.15` | Optional (`agent-service` & `mcp-server`) |
| Docker | Optional | *(not installed here)* | Optional for local container builds & Render |

## 1. Supabase (Required for Persistent Demo)
1. Create a Supabase project (PostgreSQL 17).
2. Apply migrations `001` through `009` in order from [`supabase/migrations/`](../supabase/migrations/).
3. Run `npm run seed` locally (using your `.env.local` pointing at that project) to load the `60` initial synthetic events plus `followup_clean` and `followup_persistent` batches.
4. Confirm RLS is enabled on all 17 tables (default-deny for `anon`/`authenticated`; `service_role` bypasses RLS) and `public.get_dashboard_stats` is revoked from `anon`/`authenticated`.

## 2. Render (Optional — AI Investigator & MCP Server)
1. Use [`render.yaml`](../render.yaml) to create `triageiq-agent-service` (`plan: free`, `autoDeploy: false`, `healthCheckPath: /health`).
2. Fill secrets marked `sync: false` (`GEMINI_API_KEY`, `GEMINI_MODEL`, `AGENT_SERVICE_TOKEN`).
3. Verify `agent-service` builds `kb_index/` during `docker build` with zero baked secrets.
4. Before a live demo, wake the free instance (~30–60s cold start):
   - **Bash:** `AGENT_SERVICE_URL=https://<render-host> npm run warmup`
   - **PowerShell:** `$env:AGENT_SERVICE_URL="https://<render-host>"; npm run warmup`
5. Optionally deploy `triageiq-mcp-server` with `MCP_SERVER_TOKEN` set; leave `LIVE_MODE_ENABLED=false` unless explicitly demoing Live mode.

The current Dockerfile builds a hash-embedding index, so a Gemini-configured deployment uses BM25 fallback until an index matching its configured embedder is built. The verified local MiniLM setup requires its pinned checkpoint files and the matching 384-dimensional index. Do not assume the local semantic benchmark applies to Render. For a public judged demo, keep `LIVE_MODE_ENABLED=false` and `LLM_ALLOW_LIVE_DATA=false`; do not provide GitHub credentials or upload actual organizational logs.

## 3. Vercel (Web App)
1. Import the GitHub repository in Vercel (Next.js 16 auto-detected). [`vercel.json`](../vercel.json) pins `installCommand: "npm ci"` and `buildCommand: "npm run build"`.
2. Configure environment variables for **Production** (and Preview if desired) using the matrix below. **Never add `NEXT_PUBLIC_` to `SUPABASE_SERVICE_ROLE_KEY`, `AGENT_SERVICE_TOKEN`, `GEMINI_API_KEY`, or `GITHUB_TOKEN`.**
3. Turn **Deployment Protection** OFF for the judged public demo URL (or share a bypass link).
4. After deployment, run:
   - **Bash:** `BASE_URL=https://<your-vercel-domain> npm run demo:smoke`
   - **PowerShell:** `$env:BASE_URL="https://<your-vercel-domain>"; npm run demo:smoke`

## CSP Mode (`CSP_MODE`) & Rollback
- **Default (`report-only`):** Leaving `CSP_MODE` unset sends `Content-Security-Policy-Report-Only` with `report-uri /api/csp-report` (rate-limited, size-capped at 16 KB, query strings stripped to prevent PII/token leaks).
- **Enforce (`CSP_MODE=enforce`):** Set `CSP_MODE=enforce` in Vercel/CI to emit enforcing `Content-Security-Policy`. Note: static App Router pages and Recharts/Tailwind v4 currently require `'unsafe-inline'` for inline hydration scripts/styles without per-request middleware nonces.
- **Rollback:** If any browser script/chart is blocked under `enforce`, set `CSP_MODE=report-only` and redeploy — zero code changes required.

## Environment Variables Matrix

| Variable | Required? | Server-Only? | Service | Demo-Safe Profile |
| :--- | :--- | :--- | :--- | :--- |
| `NEXT_PUBLIC_SUPABASE_URL` | Required (fallback to Local mode if unset) | No | Web | Set |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Optional (server uses service role) | No | Web | Set |
| `SUPABASE_SERVICE_ROLE_KEY` | Required for Supabase | **YES** | Web | Set |
| `TRIAGEIQ_DEFAULT_ORG` | Optional (`acme-corp`) | Yes | Web | Set (`acme-corp`) |
| `LIVE_MODE_ENABLED` | Optional | Yes | Web / MCP | **Leave unset** (returns `503` on `/api/ingest/*`) |
| `LIVE_ACCESS_CODE` | Optional | Yes | Web | Leave unset (optional extra gate for Live mode) |
| `GITHUB_TOKEN` | Optional | **YES** | Web | Leave unset |
| `GITHUB_ALLOWED_REPOS` | Optional | Yes | Web | Leave unset |
| `GITHUB_WEBHOOK_SECRET` | Optional | **YES** | Web | Leave unset |
| `AGENT_SERVICE_URL` | Optional | Yes | Web | **Leave unset** (triggers Template mode cleanly) |
| `AGENT_SERVICE_TOKEN` | Optional | **YES** | Web / Agent / MCP | Leave unset |
| `GEMINI_API_KEY` | Optional | **YES** | Agent | Leave unset |
| `GEMINI_MODEL` | Optional | Yes | Agent | Leave unset |
| `JUDGE_MODEL` | Optional | Yes | Agent Evals | Leave unset |
| `EMBEDDING_MODEL` | Optional (`gemini-embedding-001`) | Yes | Agent | Default |
| `EMBEDDING_DIM` | Optional (`768`) | Yes | Agent | Default |
| `RERANKER` | Optional (`deterministic`) | Yes | Agent | Default |
| `RAG_MEMORY_BOOST` | Optional (`0.004`) | Yes | Agent | Default |
| `LLM_ALLOW_LIVE_DATA` | Optional (`false`) | Yes | Agent | `false` |
| `MCP_SERVER_TOKEN` | Optional | **YES** | MCP | Leave unset |
