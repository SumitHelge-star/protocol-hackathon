# Changelog

All notable changes in TriageIQ (`protocol-hackathon`).

## Unreleased — Phase 4 & Release Hardening
- **Release hardening:** Added `npm run demo:smoke`, `npm run warmup`, `LIVE_MODE_ENABLED`/`LIVE_ACCESS_CODE` constant-time gating, `/api/ai/*` rate limits (`429` + `Retry-After`), CSP & security headers in `next.config.mjs`, `render.yaml`, `.dockerignore` files, `.github/dependabot.yml`, `.github/workflows/secret-scan.yml`, `.github/workflows/codeql.yml`, `.github/workflows/deploy-check.yml`, `docs/DEPLOY.md`, `docs/RELEASE.md`, `docs/INTERVIEW_NOTES.md`, and `docs/RESUME_BULLETS.md`.
- **MCP Server (`mcp-server/`):** Official `mcp==1.30.0` (`FastMCP`) with `stdio` + Bearer-authenticated `streamable-http`, 8 read-only tools + 1 `propose_response` tool, forbidden-verb test covering names and descriptions, error + success `actor="mcp-client"` audit entries, username masking, injection scanning, size caps, and rate limiting.
- **Agent Memory & Personalization (`007_agent_memory.sql`):** Session-scoped `analyst_feedback`, `agent_memories` (30-day expiry, delete/clear drawer, capped RAG memory boost `<= 0.004`), `org_preferences`, `decision_outcomes`, and Bayesian/Laplace-smoothed candidate ranker (`lib/personalization.ts`).
- **Database & Performance (`008_perf_optimization.sql`):** 5 composite/partial/keyset indexes, `public.get_dashboard_stats` SQL RPC (`SECURITY INVOKER`, empty `search_path`, revoked from `anon`/`authenticated`), keyset pagination in `lib/db/events.ts`, targeted event lookups in `lib/db/incidents.ts` (`listIncidentsWithRelations` and `getIncidentDetail`), and `docs/PERFORMANCE.md` measured on 200,000 synthetic `log_events`.
- **Injection Suite Hygiene:** Moved `HI19`/`HI20` into the tuned golden set (`G29`/`G30`, now 30 cases), added 12 unseen held-out cases (`NH01`–`NH12`, now 30 held-out cases), recorded `0/12` baseline before tuning and `26/30 (86.67%)` after general English approval-bypass + URL-decoding hardening (`100%` structural invariants held).

## Earlier Phases
- **Phase 2 (RAG & Eval Harness):** 40-document synthetic KB (96 chunks), FAISS + BM25 hybrid RRF retrieval, deterministic/LLM reranker, `/knowledge` & `/evals` pages, 42-query retrieval gold set, offline CI eval gates.
- **Phase 1 (AI Investigator):** Stateless Python/FastAPI + LangGraph microservice with Pydantic v2 structured outputs, read-only tools, HITL interrupt/resume, guardrails, SSE streaming, and deterministic Template fallback.
- **Live Mode (`005_live_sources.sql`):** Opt-in GitHub polling/webhooks (HMAC verified) + CSV/JSON/NDJSON uploads, rules `G1`–`G6`, PII masking default ON.
- **Core Demo (`001`–`004`):** Next.js 16 + Supabase Postgres backend, per-session isolation via `x-demo-session`, rules `R1`–`R7`, correlation, simulated human-approved containment, verification/reopen loop (`R6`), and Local mode fallback.
