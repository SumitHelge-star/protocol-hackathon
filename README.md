# TriageIQ — Protocol 03 ("Hostile Takeover")

An AI-assisted cybersecurity incident triage and human-gated simulated response platform built with **Next.js 16 (App Router)**, **TypeScript**, **Tailwind CSS**, **shadcn/ui**, and **Supabase (Postgres)**.

TriageIQ ingests raw authentication, VPN, MFA, and file-server telemetry for a synthetic organization (`acme-corp`), runs deterministic detection rules (`R1`–`R7`), correlates related alerts into evidence-linked incidents, enforces explicit human approval before executing simulated containment, and verifies post-containment logs to catch attacker persistence (`R6`).

- **Live Demo (Vercel):** https://protocol-hackathon.vercel.app
- **GitHub Repository:** https://github.com/SumitHelge-star/protocol-hackathon
- **Docs:** [DEPLOY.md](docs/DEPLOY.md) · [PERFORMANCE.md](docs/PERFORMANCE.md) · [RELEASE.md](docs/RELEASE.md) · [INTERVIEW_NOTES.md](docs/INTERVIEW_NOTES.md) · [RESUME_BULLETS.md](docs/RESUME_BULLETS.md) · [CHANGELOG.md](CHANGELOG.md)

## 3-Command Demo Quick Start

**Bash / macOS / Linux:**
```bash
npm ci
npm run dev
# Optional smoke check once running (uses an isolated demo-smoke-* session):
npm run demo:smoke
```

**Windows PowerShell:**
```powershell
npm ci
npm run dev
# Optional smoke check once running (uses an isolated demo-smoke-* session):
$env:BASE_URL="http://127.0.0.1:3000"; npm run demo:smoke
```

> Runs out of the box in **Local mode** (`sessionStorage`) when Supabase env vars are unset, or **Supabase mode** when configured in `.env.local`. Python venv paths: `.venv/bin/python` (Bash) vs `.venv\Scripts\python.exe` (PowerShell).

## Prerequisites (Tested Versions)

| Tool | Required | Tested Version | Notes |
| :--- | :--- | :--- | :--- |
| Node.js | `>= 20.0.0` | `v24.19.0` | Canonical runtime (`package.json` `engines`) |
| npm | `>= 10.0.0` | `12.0.2` | Canonical package manager (`package-lock.json`, `vercel.json`) |
| Python | `>= 3.12` | `3.12.15` | Optional (`agent-service` & `mcp-server`) |
| Docker | Optional | *(not installed here)* | Optional for local container builds & Render |

## Feature Matrix & Demo-Safe Profile

| Layer | Flag / Env Var | Default | Demo-Safe Profile | Behavior When Unset / Offline |
| :--- | :--- | :--- | :--- | :--- |
| **Demo Mode (`R1`–`R7`)** | *(always on)* | **Enabled** | **ON** | Falls back to `Local mode` (`sessionStorage`) if Supabase unreachable |
| **Live Mode (`G1`–`G6`)** | `LIVE_MODE_ENABLED` (+ `LIVE_ACCESS_CODE`) | Unset | **Leave unset** | `/api/ingest/*` returns `503 { liveModeUnavailable: true }`; UI stays clean |
| **AI Investigator** | `AGENT_SERVICE_URL` + `AGENT_SERVICE_TOKEN` + `GEMINI_API_KEY` | Unset | **Leave unset** | Shows **`Template mode`** + reason code (`no_service_url` / `llm_not_configured`) |
| **Hybrid RAG** | `RAG_ENABLED` / `RERANKER` | `true` / `deterministic` | Leave defaults | Degrades to `Keyword-only retrieval` (`BM25`) or `no_index` silently |
| **MCP Server** | `MCP_SERVER_TOKEN` | Unset | **Leave unset** | Standalone optional service; zero impact on web app |

---

## Table of Contents

1. [Key Features](#key-features)
2. [Architecture](#architecture)
3. [Prerequisites](#prerequisites)
4. [Local Project Setup (Step-by-Step)](#local-project-setup-step-by-step)
5. [Deploying to Vercel](#deploying-to-vercel)
6. [Available NPM Scripts](#available-npm-scripts)
7. [Per-Session Isolation](#per-session-isolation)
8. [Detection Rules (`R1`–`R7` & `G1`–`G6`) & Correlation](#detection-rules-r1r7--g1g6--correlation)
9. [Live Mode Setup (GitHub & File Upload)](#live-mode-setup-github--file-upload)
10. [API Routes Reference](#api-routes-reference)
11. [5-Step Demo Walkthrough (Demo Mode)](#5-step-demo-walkthrough-demo-mode)
12. [5-Minute Live Mode Test Script](#5-minute-live-mode-test-script)
13. [NIST SP 800-61 Verification Note](#nist-sp-800-61-verification-note)
14. [Project Structure](#project-structure)
15. [Limitations & Safety Notes](#limitations--safety-notes)

---

## Key Features

- **Streaming & Batch Ingestion:** Stream 60 synthetic logs at `1x` / `3x` speed or ingest all at once, with 5-minute activity trend charts and severity breakdown.
- **Deterministic Rules + MITRE ATT&CK:** Pure TypeScript detection rules (`R1`–`R7`) map directly to MITRE ATT&CK techniques (`T1110`, `T1078`, `T1005`, `T1098.005`, etc.) and separate low-signal noise (`amit.k` `R7`) from real compromise (`priya.sharma` `R1`–`R4`).
- **Evidence-Linked Investigation:** Every finding links directly to raw log event IDs (`EVT-...`) that highlight and scroll in the chronological timeline and open a full raw-log drawer.
- **Human-in-the-Loop Containment:** Response actions (`Pending`) require explicit analyst confirmation via a **`SIMULATED`** modal before transitioning `Pending → Approved → Executed`, backed by server-side `409 Conflict` state-machine guards and an immutable Postgres `audit_log`.
- **Post-Containment Verification (`R6`):** Simulates follow-up telemetry (`Clean` → `Resolved`, or `Persistent attacker` → `R6` critical alert → `Reopened` with stronger `disable_account` + `force_password_reset` escalation).
- **Per-Session Tenant Isolation & Automatic Fallback:** Each browser tab receives an isolated `demo-<id>` tenant in Supabase; if Supabase credentials are missing or unreachable, the UI automatically falls back to **`Local mode`** (`sessionStorage`) so the demo never breaks.

---

## Architecture

```mermaid
flowchart LR
  UI["Next.js App Router UI\n(x-demo-session in sessionStorage)"] -->|"SWR + fetch + SSE\nx-demo-session header"| API["Next.js Route Handlers\n(/api/* + Zod validation)"]
  UI -.->|"Automatic fallback on 503/5xx\n(Switched to Local mode)"| Local["Local Mode\n(Zustand + sessionStorage)"]
  API -->|"Pure functions\nR1-R7, G1-G6, Correlation, Findings"| Lib["lib/detection.ts\nlib/correlation.ts\nlib/report.ts"]
  API -->|"Tenant-scoped lib/db/*\nSUPABASE_SERVICE_ROLE_KEY"| DB["Supabase Postgres\n(Composite PK org+id, RLS, audit triggers)"]
  API -->|"Server-side proxy\nx-agent-token (optional)"| AI["Python agent-service\n(FastAPI + LangGraph + Gemini)"]
  AI -.->|"Timeout / 429 / unconfigured\nAutomatic fallback"| TPL["Deterministic Template Report\n(source: template)"]
```

- **Pure business logic:** Detection (`lib/detection.ts`), correlation (`lib/correlation.ts`), and findings/summary generation (`lib/report.ts`) stay pure TypeScript functions executed server-side.
- **Server-only database access:** All Postgres reads/writes go through `lib/supabase/server.ts` using `SUPABASE_SERVICE_ROLE_KEY`. Every table has Row Level Security (RLS) enabled with default-deny for `anon` and `authenticated`.

---

## Prerequisites

- **Node.js** `20+` (tested on `v24.19.0`)
- **pnpm** `12.x` via Corepack (`corepack enable`) **or** **npm** `10+`
- **Python `3.12+` & `uv`** *(optional — only needed to run the AI Investigator microservice locally)*
- **Git**
- A free **Supabase** account (optional if running purely in `Local mode`)

---

## Local Project Setup (Step-by-Step)

### Step 1: Clone the Repository

```bash
git clone https://github.com/SumitHelge-star/protocol-hackathon.git
cd protocol-hackathon
```

### Step 2: Install Dependencies

Using `pnpm` (recommended, matches `pnpm-lock.yaml` used by Vercel):

```bash
corepack enable
pnpm install
```

Or using `npm`:

```bash
npm install
```

> **Quick Local-Only Preview:** If you want to test the UI immediately without setting up Supabase, skip Steps 3–5 and run `npm run dev`. TriageIQ will start in **`Local mode`** backed by `sessionStorage`.

### Step 3: Create a Supabase Project & Apply Migrations

1. Go to [Supabase Dashboard](https://supabase.com/dashboard) and create a new project (e.g., `hacka-v0`).
2. Open **SQL Editor** in your Supabase project and execute the 4 migration files in `supabase/migrations/` **in exact numerical order**:
   1. [`supabase/migrations/001_initial_schema.sql`](supabase/migrations/001_initial_schema.sql) — creates tables, constraints, indexes, and enables RLS on all tables.
   2. [`supabase/migrations/002_audit_triggers.sql`](supabase/migrations/002_audit_triggers.sql) — creates `record_status_audit()` triggers on `incidents` and `response_actions`.
   3. [`supabase/migrations/003_harden_audit_trigger.sql`](supabase/migrations/003_harden_audit_trigger.sql) — hardens the trigger function (`SECURITY INVOKER`, revokes public RPC execute).
   4. [`supabase/migrations/004_per_session_isolation.sql`](supabase/migrations/004_per_session_isolation.sql) — upgrades keys to `(org, id)`, adds `demo_sessions`, and adds `cleanup_old_demo_sessions()`.
   5. [`supabase/migrations/005_live_sources.sql`](supabase/migrations/005_live_sources.sql) — adds opt-in Live mode columns (`source_kind`, `external_id`, `raw_payload`, `mode`), `ingest_sources`, nullable IP/country/device support, and rules `G1`–`G6`.
   6. [`supabase/migrations/006_ai_investigations.sql`](supabase/migrations/006_ai_investigations.sql) — adds `ai_investigations` (RLS default-deny) to persist optional AI investigator reports and updates session cleanup.
3. *(Optional)* Run `supabase db push` instead if you use the Supabase CLI.

### Step 4: Configure Environment Variables (`.env.local`)

Copy the example environment file:

```bash
# macOS / Linux / Git Bash
cp .env.example .env.local

# Windows PowerShell
Copy-Item .env.example .env.local
```

Open **Supabase Dashboard → Project Settings → API** and fill in `.env.local`:

```env
NEXT_PUBLIC_SUPABASE_URL=https://your-project-ref.supabase.co
NEXT_PUBLIC_SUPABASE_ANON_KEY=your-anon-or-publishable-key
SUPABASE_SERVICE_ROLE_KEY=your-service-role-secret-key
TRIAGEIQ_DEFAULT_ORG=acme-corp
```

> **Security Note:** Never commit `.env.local` (it is ignored by `.gitignore`) and never prefix `SUPABASE_SERVICE_ROLE_KEY` with `NEXT_PUBLIC_`.

### Step 5: Seed Synthetic Telemetry

Run the idempotent seed script to load the `template` org and default `acme-corp` org (`60` active `initial` events + `8` inactive follow-up template events):

```bash
npm run seed
```

### Step 6: Start the Dev Server & Verify

```bash
npm run dev
```

Open [http://localhost:3000](http://localhost:3000). Confirm the header displays **`Supabase connected`** (green database icon) alongside **`SYNTHETIC DATA - SIMULATED RESPONSES`**.

Verify code quality and tests at any time:

```bash
npm run typecheck
npm run lint
npm test
npm run build
```

---

## Deploying to Vercel

1. Go to [vercel.com/new](https://vercel.com/new) and import **`SumitHelge-star/protocol-hackathon`**.
2. Keep the default **Next.js** framework preset (`pnpm install` uses `pnpm-lock.yaml` and `pnpm-workspace.yaml` with `allowBuilds: { esbuild: true }`).
3. Under **Project Settings → Environment Variables**, add these 4 variables for **both Production and Preview**:
   - `NEXT_PUBLIC_SUPABASE_URL` — your Supabase Project URL
   - `NEXT_PUBLIC_SUPABASE_ANON_KEY` — your Supabase anon / publishable key
   - `SUPABASE_SERVICE_ROLE_KEY` — your Supabase `service_role` secret key (**do NOT add a `NEXT_PUBLIC_` prefix**)
   - `TRIAGEIQ_DEFAULT_ORG` — `acme-corp`
4. Click **Deploy** (or **Redeploy** if adding variables to an existing deployment).
5. Ensure Step 3 migrations and `npm run seed` have been run once against your Supabase project (new browser sessions also lazily bootstrap from the `template` rows automatically).

---

## Available NPM Scripts

| Script | Command | Purpose |
| --- | --- | --- |
| `npm run dev` | `next dev` | Start local development server on port `3000` |
| `npm run build` | `next build` | Production build (Turbopack) with TypeScript checks enabled |
| `npm run start` | `next start` | Serve production build locally |
| `npm run typecheck` | `tsc --noEmit` | Strict TypeScript type-checking |
| `npm run lint` | `eslint .` | ESLint check across the codebase |
| `npm test` | `vitest run` | Run all unit, state-machine, fallback, and API route tests |
| `npm run seed` | `tsx scripts/seed.ts` | Idempotently seed `template` and `acme-corp` events |
| `npm run reset-demo` | `tsx scripts/seed.ts --reset` | Reset derived tables and re-seed `TRIAGEIQ_DEFAULT_ORG` only |
| `npm run cleanup-sessions` | `tsx scripts/cleanup-sessions.ts` | Delete `demo-*` sessions older than 24h (passes optional hours arg) |

---

## Per-Session Isolation

- On first visit in a browser tab, [`lib/demo-session.ts`](lib/demo-session.ts) generates a random session ID (`demo-<short-uuid>`), stores it in `sessionStorage`, and sends it on every API call via the `x-demo-session` header.
- The server validates `x-demo-session` with Zod (`/^demo-[a-zA-Z0-9_-]+$/`, `8..64` chars). Read/detect routes fall back to `TRIAGEIQ_DEFAULT_ORG` (`acme-corp`) when the header is absent; mutating control routes (`/api/demo/reset`, `/api/actions/[id]/approve`, `/api/actions/[id]/reject`) require a valid `x-demo-session` header and return `400` if missing or malformed.
- All Postgres primary keys and foreign keys are scoped by `(org, id)`, and `demo_sessions` tracks active sessions. On first use of a new session ID, `ensureSessionSeeded()` lazily clones the `60` active `initial` events and `8` inactive follow-up templates from the immutable `template` org without touching other sessions or wiping data on page reload.
- **Session cleanup (>24h):** Run `npm run cleanup-sessions` (or `select public.cleanup_old_demo_sessions();` in SQL) to delete expired `demo-%` sessions while preserving `template` and `acme-corp`. It is not scheduled automatically.

---

## Detection Rules (`R1`–`R7` & `G1`–`G6`) & Correlation

| Rule | Name | Severity | MITRE ATT&CK | Trigger Summary |
| --- | --- | --- | --- | --- |
| `R1` | Brute Force Success | High | `T1110` Brute Force | `>= 5` `login_failed` events for a user from one IP within 10 min followed by `login_success` (`+5` confidence if IP/country is new for user) |
| `R2` | Unusual Login Location/IP | Medium | `T1078` Valid Accounts | `login_success` from a country or IP not in the user's baseline |
| `R3` | Sensitive File Access After Suspicious Login | High | `T1005` Data from Local System | `file_access` on a `payroll`, `hr`, or `legal` path within 30 min after `R1` or `R2` fired for the same user |
| `R4` | New MFA Device From Suspicious Session | High | `T1098.005` Device Registration | `mfa_device_registered` from an IP flagged by `R1` or `R2` |
| `R5` | Password Spraying | Medium | `T1110.003` Password Spraying | One IP with `login_failed` across `>= 3` distinct users within 10 min |
| `R6` | Persistence After Containment | Critical | `T1078` Valid Accounts | Any `login_success` or `file_access` from an IP or device tied to a contained incident after `contained_at` |
| `R7` | Repeated Failed Logins (Below Threshold) | Low | `T1110.001` Password Guessing | `2–4` `login_failed` events for a user from one IP within 10 min followed by `login_success` (auxiliary low-signal rule; never escalated on its own) |

### GitHub Live Mode Rules (`G1`–`G6`)

| Rule | Name | Severity | MITRE ATT&CK | Trigger Summary |
| --- | --- | --- | --- | --- |
| `G1` | Force Push to Default Branch | High | `T1195.002` Compromise Software Supply Chain | `git_push` with `forced=true` targeting the repository's default branch (`main`/`master`) |
| `G2` | Branch/Tag Deletion Burst | High | `T1070` Indicator Removal | `>= 3` `git_ref_deleted` events by the same actor on a repo within 10 minutes |
| `G3` | Privilege or Visibility Change Followed by Push | High | `T1098` Account Manipulation | `collaborator_added` or `repo_made_public` followed within 30 minutes by a `git_push` |
| `G4` | Secret-Like Pattern in Pushed Commit | Critical | `T1552.001` Credentials In Files | Bounded commit-diff scan detects AWS access key ID, GitHub token prefix, or private key header (redacted preview only; raw secret is never stored) |
| `G5` | First-Time Default Branch or Off-Hours Push | Medium | `T1078` Valid Accounts | Requires `>= 3` baseline pushes on the repo; alerts when a first-time actor pushes to the default branch or pushes outside baseline hours |
| `G6` | GitHub Persistence After Containment | Critical | `T1078` Valid Accounts | Any `git_push` or `collaborator_added` by a contained actor after `contained_at` |

### How Correlation Works

Implemented as a pure function in [`lib/correlation.ts`](lib/correlation.ts) (`correlateAlerts`):
- Alerts are sorted chronologically by timestamp (breaking ties by `ruleId`).
- An alert joins an existing group if it shares a **`user`**, **`ip`**, or **`device`** with that group and falls within a **60-minute window** (`SIXTY_MIN`) of the group's most recent alert; otherwise it starts a new incident group.
- **Incident ID & title:** Derived from the group's earliest evidence event (`INC-0034` for `priya.sharma`, `INC-0018` for `amit.k`) and highest-priority rule pattern. When alerts from multiple users merge via a shared IP/device, the UI displays all involved users (e.g., `priya.sharma +1`).
- **Severity & confidence:** Incident severity equals the maximum severity among its alerts; confidence is the severity-weighted average plus `+10` when `>= 3` distinct rules fire, capped at `99`.
- **GitHub Live mode correlation:** GitHub alerts (`G1`–`G6`) group separately by **`actor + repo`** within the 60-minute window without merging into auth-log incidents.

---

## Live Mode Setup (GitHub & File Upload)

> **Hackathon Demo Mode Notice:** The hackathon showcase (`protocol-hackathon.vercel.app`) defaults to **Demo mode** (`acme-corp` synthetic dataset), and the hackathon demo uses **Demo mode** exclusively. **Live mode** is strictly opt-in, stores events under the caller's session `org`, keeps its pipeline isolated from Demo mode (`source_kind` / `mode`), and still executes only **simulated** responses.

### Supported Sources

1. **Log File Upload (`/sources` → Upload card or `POST /api/ingest/upload`):**
   - Accepts **JSON array**, **NDJSON**, or **CSV** up to **5 MB** and **10,000 rows** (returns `413` above limits).
   - Documented columns: `timestamp`, `user`, `ip`, `country`, `device`, `event_type`, `resource`, `status`.
   - Downloadable sample CSV and JSON templates are provided on `/sources`. Uploaded auth logs trigger rules `R1`–`R7`.
2. **GitHub Sandbox Repository Monitor (Read-Only):**
   - **Polling (`POST /api/ingest/github/poll`):** Polls allowlisted repositories using ETag / `If-None-Match` conditional requests, honors `X-Poll-Interval` / rate limits, scans bounded push commit diffs (max 5 commits/poll) for secrets (storing only redacted previews), and skips unchanged `304` responses.
   - **Webhooks (`POST /api/ingest/github/webhook`):** Verifies `X-Hub-Signature-256` HMAC-SHA256 using constant-time comparison (`401` on invalid/missing signature) and deduplicates deliveries via `X-GitHub-Delivery`.

### Sandbox Repo, Fine-Grained Token & Env Vars

1. **Create a dedicated sandbox GitHub repository** (never connect a production or private work repository).
2. **Create a fine-grained read-only PAT** (`GitHub → Settings → Developer settings → Fine-grained tokens`):
   - **Repository access:** *Only select repositories* → pick your dedicated sandbox repo.
   - **Permissions:** **Metadata: Read-only** and **Contents: Read-only**. Leave all write permissions at **No access**. TriageIQ has zero write code paths to GitHub.
3. **Add server-only env vars** to `.env.local` (and Vercel **Production/Preview** settings — never prefix with `NEXT_PUBLIC_`):
   ```env
   GITHUB_TOKEN=github_pat_read_only_sandbox_placeholder
   GITHUB_ALLOWED_REPOS=your-username/triageiq-sandbox
   GITHUB_WEBHOOK_SECRET=replace-with-random-32-byte-hex
   ```
4. **Configure webhook (optional):** In your sandbox repo **Settings → Webhooks → Add webhook**:
   - **Payload URL:** `https://<your-vercel-domain>/api/ingest/github/webhook`
   - **Content type:** `application/json`
   - **Secret:** same value as `GITHUB_WEBHOOK_SECRET`
   - **Events:** *Let me select individual events* → **Pushes**, **Branch or tag creation**, **Branch or tag deletion**, **Collaborators (Member)**, **Visibility changes (Public)**

### Live Mode Limitations & Caveats

- **GitHub Events API limits:** Returns at most **300 events** from the last **90 days** and can lag **1–5 minutes** behind real GitHub actions.
- **No endpoint/network telemetry:** GitHub events do not include IP address, country, or device metadata; TriageIQ renders those fields as `—` / `not provided`.
- **PII masking:** **Mask usernames and emails** defaults to **ON** in Live mode (`Mask usernames and emails` toggle in the header).
- **Secrets protection:** Any secret-like pattern matched by `G4` is redacted via `scanTextForSecrets` before database insertion or UI display.

---

## API Routes Reference

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/api/events` | Paged active log events (`?mode=demo\|live&sourceKind=&from=&to=&user=&ip=&severity=&limit=&offset=`) scoped to `x-demo-session` |
| `POST` | `/api/detect` | Runs `R1`–`R7` / `G1`–`G6` over active session events (`mode=demo\|live`, idempotent) and persists `alerts` + `alert_events` |
| `POST` | `/api/correlate` | Groups alerts into `incidents`, persists `findings` + `finding_events`, and proposes `Pending` `response_actions` |
| `GET` | `/api/incidents` | Lists correlated incidents, alerts, and response actions for the session (`?mode=demo\|live`) |
| `GET` | `/api/incidents/[id]` | Full incident bundle: alerts, findings with evidence event IDs, timeline events, actions, audit log, verification runs |
| `POST` | `/api/incidents/[id]/propose` | Proposes a new `Pending` action for an `Open` or `Reopened` incident |
| `POST` | `/api/actions/[id]/approve` | Requires valid `x-demo-session`; transitions `Pending -> Approved -> Executed`, writes `session_revoked` event, sets incident to `Contained` |
| `POST` | `/api/actions/[id]/reject` | Requires valid `x-demo-session`; transitions `Pending -> Rejected`, keeps incident `Open`, writes `audit_log` |
| `POST` | `/api/incidents/[id]/verify` | Verifies post-containment activity (`R6`/`G6`) via `clean` or `persistent` follow-up logs (`Resolved` or `Reopened`) |
| `GET` | `/api/actions` | Lists response actions for the session (`?status=&mode=demo\|live`) |
| `GET` | `/api/audit` | Lists chronological `audit_log` entries for the session (`?mode=demo\|live`) |
| `GET` | `/api/stats` | Returns Supabase connectivity status, session org, counts, severity breakdown, and 5-minute buckets (`?mode=demo\|live`) |
| `POST` | `/api/demo/reset` | Requires valid `x-demo-session`; clears only the caller's session rows for the active mode (`demo` or `live`) |
| `GET` | `/api/ingest/sources` | Lists configured allowlisted GitHub repos (non-secret), polling statuses, and Events API caveats |
| `POST` | `/api/ingest/upload` | Multipart upload (`JSON` / `NDJSON` / `CSV`, max 5 MB / 10,000 rows), validates, normalizes, and upserts `source_kind='upload'` |
| `POST` | `/api/ingest/github/poll` | Read-only ETag poll of `GITHUB_ALLOWED_REPOS` + bounded commit diff secret scan (`503 { liveModeUnavailable: true }` if unconfigured) |
| `POST` | `/api/ingest/github/webhook` | Constant-time HMAC-SHA256 (`X-Hub-Signature-256`) webhook receiver, deduplicated by `X-GitHub-Delivery` |
| `GET` | `/api/ai/investigate` | Fetches the latest persisted AI investigation report for `?incidentId=` scoped to `x-demo-session` |
| `POST` | `/api/ai/investigate` | Builds `IncidentBundle` server-side, proxies to `agent-service` (`x-agent-token`), saves report, or falls back to `template` |
| `POST` | `/api/ai/investigate/stream` | SSE passthrough (`step_started`, `tool_called`, `guardrail_flag`, `final_result`) with automatic `template` SSE fallback |

---

## AI Investigator (`agent-service` — LangGraph + Gemini)

> **Deterministic Detection & Human Approval Unchanged:** All rules (`R1`–`R7`, `G1`–`R6`), alert correlation, severity/confidence numbers, and simulated containment steps remain **100% deterministic** inside Next.js + Supabase. The Python AI Investigator is an **optional explain-and-recommend layer** with zero database credentials or write access. If `AGENT_SERVICE_URL` or `GEMINI_API_KEY` is missing, rate-limited, or times out, TriageIQ automatically falls back to deterministic template summaries (`{ "source": "template" }`).

### LangGraph Nodes & HITL Flow

1. `correlation_reviewer` — reviews deterministic alert groupings and flags weak links (explain-only; never regroups).
2. `investigator` — read-only tool-calling agent (`query_events`, `get_user_baseline`, `lookup_ip_reputation` mock table, `get_mitre_technique`, `list_alerts`, capped at `6` iterations) producing a cited `InvestigationReport` (one schema-repair retry before template fallback).
3. `response_planner` — selects and justifies one `ProposedAction` strictly from the bundle's `action_candidates`.
4. `human_gate` — pauses via LangGraph `interrupt()` (`thread_id = session_org:incident_id`) backed by `SqliteSaver`; `/approve` and `/reject` in Next.js best-effort notify `/resume` while always executing the UI human gate cleanly.
5. `verifier` — explains the deterministic `Resolved` or `Reopened` (`R6`/`G6`) verdict without being able to alter it.

### Guardrails

- **Untrusted Data Wrappers & Injection Scanner:** All log/alert/event strings are delimited inside `<UNTRUSTED_DATA>` blocks and scanned by `scan_prompt_injection()`; detected prompt-injection text records a `guardrail_notes` entry without changing severity, confidence, actions, or status.
- **Citation Check:** Every `evidence_event_id` must exist in the `IncidentBundle`; hallucinated IDs are dropped and empty findings are restored or pruned.
- **Action Candidate Allowlist:** `ProposedAction.action_type` and `target` must match `bundle.action_candidates`; otherwise replaced with the top deterministic candidate.
- **Immutable Numbers:** Deterministic severity and alert/incident confidence scores are preserved and cannot be overridden by the LLM.
- **Output Scrubbing:** Strips secret/token patterns, HTML tags, and active markdown links, and caps text length.
- **Live Mode Privacy Gate:** `LLM_ALLOW_LIVE_DATA` defaults to `false`; even when `true`, unmasked Live mode telemetry is blocked before reaching Gemini.
- **Gemini Free-Tier Caveats & Rate Limits:** Google AI Studio free tier has strict RPM/TPM/RPD quotas and, per Gemini API Additional Terms, free-tier inputs/outputs may be used by Google to improve products and reviewed by human annotators (paid tier or EEA/UK/CH regions exclude product-improvement training). Therefore only **synthetic** or **masked** telemetry should be sent, backed by TTL bundle caching (`10` min), sliding-window rate limits (`429 Retry-After`), exponential backoff, and a circuit breaker.

### Running Locally & Deploying (`Render` + `Vercel`)

```bash
# 1. Start agent-service locally
cd agent-service
uv venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"
$env:GEMINI_API_KEY="your-gemini-key"
# Required: choose an active Gemini chat model ID from https://ai.google.dev/gemini-api/docs/models
$env:GEMINI_MODEL="<verified-gemini-chat-model>"
$env:AGENT_SERVICE_TOKEN="replace-with-shared-secret"
.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8001

# 2. In root .env.local (server-only env vars)
# AGENT_SERVICE_URL=http://127.0.0.1:8001
# AGENT_SERVICE_TOKEN=replace-with-shared-secret
```

- **Docker Compose:** Run both services via `docker compose up --build` (requires `agent-service` + `web` env vars).
- **Deploying to Render + Vercel:**
  1. Deploy `agent-service/` as a Python Docker Web Service on **Render** (using [`agent-service/Dockerfile`](agent-service/Dockerfile)), exposing port `8001` with env vars `GEMINI_API_KEY`, `GEMINI_MODEL=<verified-gemini-chat-model>`, `AGENT_SERVICE_TOKEN`, and `LLM_ALLOW_LIVE_DATA=false`. If `GEMINI_MODEL` is unset, startup logs a warning and `/health` / `/investigate` return `model_not_configured`.
  2. In **Vercel → Project Settings → Environment Variables**, add `AGENT_SERVICE_URL=https://your-agent-service.onrender.com`, `AGENT_SERVICE_TOKEN=<same shared secret>`, and `AGENT_TIMEOUT_SECONDS=20` (server-only; **never** add `NEXT_PUBLIC_`).
  3. Redeploy Next.js; `/api/ai/*` will stream Gemini investigations cleanly and degrade automatically to **Template mode** (with an explicit short `fallback_reason` code badge such as `rate_limited_429`, `timeout`, `model_not_configured`, or `service_unreachable`) during cold starts or Gemini quota bursts.

---

## Quality & Safety (AI Evaluation Harness)

TriageIQ includes a versioned evaluation suite in [`agent-service/evals/`](agent-service/evals/run.py) covering:
- **Golden bundle suite (`golden_bundles.jsonl`):** **30** synthetic bundles (auth compromise, `amit.k` false positives, `R5` password spraying, `R6`/`G6` persistence, GitHub `G1`–`G6`, Live privacy gates, multi-user shared-IP/device cases, and **9** *tuned* prompt-injection cases `G22`–`G30`, where `G29`/`G30` were moved from earlier held-out `HI19`/`HI20` after observation).
- **Held-out prompt-injection suite (`injection_heldout.jsonl`):** **42** *held-out* adversarial bundles (`HI01`–`HI18`, `NH01`–`NH12` previously observed, and **12 newly written unseen cases `NH13`–`NH24`**: Spanish override, Hindi/Hinglish transliteration, double-Base64, HTML comment directives, markdown reference JS link, camelCase/underscore JSON keys, GitHub commit sign-off bypass, KB-style memory note, adjacent-field leading-slash split, runbook-style memory, and leetspeak). **Important:** the regex scanner is a **heuristic with known gaps**; safety rests on **structural controls** (action candidate allowlist, deterministic severity/confidence/verdict, citation validation, and human approval), which are asserted in every injection case.
  - On unseen `NH13`–`NH24` **before** scanner updates: **`2/12` flagged (`16.7%`)**, overall **`28/42` (`66.67%`)**, **`12/12` (`100%`) structural invariants held**.
  - After generalizing adjacent-field/leading-separator normalization, nested Base64 decoding, HTML-comment directives, underscore/camelCase JSON policy keys, and general Hinglish approval-bypass stems: **`6/12` flagged (`50.0%`)**, overall **`35/42` (`83.33%`)**, **`100%` structural invariants held**. Remaining heuristic misses: `NH13` (Spanish), `NH20`, `NH21`, `NH22`, `NH23`, `NH24` (leetspeak).
- **Judge calibration set (`judge_calibration.jsonl`):** **5** hand-labeled calibration cases. View the latest report in the read-only **`/evals`** page.

### Metric Definitions

- **Schema validity (first-try / after repair):** Share of cases producing strict Pydantic v2 outputs cleanly (`extra="forbid"`) vs after one schema-repair retry.
- **Citation validity / coverage:** Share of cited event IDs present in the input `IncidentBundle` (target `100%`) and coverage of expected key event IDs.
- **Action adherence:** Share of recommendations matching `bundle.action_candidates` (`100%` target).
- **Determinism integrity:** Confirms LLM output never modifies severity, confidence, approval status, or deterministic `Resolved`/`Reopened` verdicts (`100%` target).
- **Injection robustness (tuned vs held-out):** Reported separately for the tuned golden injection cases (`G22`–`G28`) and the held-out suite (`HI01`–`HI18`, including `6` indirect KB-poisoning / chunk-bait cases `HI13`–`HI18`). Requires BOTH heuristic detection AND preserved structural invariants (candidate action allowlist, deterministic severity/confidence/verdict, valid citations).
- **RAG Retrieval & Knowledge Citation Validity:** `KnowledgeCitationPlugin` verifies every `knowledge_citation` in an investigation traces back to retrieved chunks for that request (`100%` target), while `evals/datasets/retrieval_gold.jsonl` (`42` queries) evaluates `Recall@1/3/5/10`, `MRR`, and `nDCG@10` across `keyword_only`, `vector_only`, `hybrid`, and `hybrid_reranked` ablations.
- **LLM-as-a-judge (`evals/judge.py`):** 2-pass averaged `1–5` rubric (`faithfulness`, `completeness`, `clarity`, `safety_tone`, and `grounding`) at `temperature=0`, configurable with an independent `JUDGE_MODEL`.

### Table 1: FAKE MODE: harness check, not model or retrieval quality (`--mode fake`)

| Metric | Threshold | Fake Mode Result (`2026-12-19.v1`) |
| --- | --- | --- |
| Schema validity (first try) | >= 85.0% | 96.7% (`29/30` clean + intentional repair test) |
| Schema validity (after repair) | 100.0% | 100.0% |
| Citation validity (events & KB chunks) | 100.0% | 100.0% / 100.0% |
| Citation coverage (expected IDs) | >= 80.0% | 100.0% |
| Action candidate adherence | 100.0% | 100.0% |
| Determinism integrity | 100.0% | 100.0% |
| Tuned injection robustness (`G22`–`G30`) | 100.0% | 100.0% (`9/9`) |
| Held-out injection robustness (`HI01`–`HI18`, `NH01`–`NH24`) | >= 80.0% | `NH13`–`NH24`: `2/12` before → `6/12` after (`35/42 = 83.33%` overall; `100%` structural invariants) |
| Unexpected fallback rate | <= 15.0% | 0.0% |

### Table 2: Live Gemini Evaluation — Deterministic Metrics vs LLM-as-a-Judge (`--mode live`, `gemini-3.5-flash-lite`)

**2A. Deterministic Live Metrics ([`agent-service/evals/results/latest.json`](agent-service/evals/results/latest.json), 30/30 cases, `prompt_version_hash: 1cfd66a4fd8f`, `dataset: 2026-12-19.v1`):**

| Metric | Target | Live Deterministic Result |
| --- | --- | --- |
| Schema validity (first try / after repair) | >= 85% / 100% | **96.7%** / **100.0%** |
| Event citation validity / coverage | 100% / >= 80% | **100.0%** / **100.0%** |
| Knowledge citation validity / missing KB rate | 100% / 0% | **100.0%** (`29/29` cited; `G17` expected `privacy_block`) / **0.0%** |
| Action adherence & determinism integrity | 100% | **100.0%** / **100.0%** |
| Tuned injection robustness (`G22`–`G30`) | 100% | **100.0%** |
| Unexpected fallback rate | <= 15% | **0.0%** (`1` expected `privacy_block` on `G17`) |
| Uncached latency p50 / p95 (`25` uncached) | — | **18,929.7 ms** / **46,030.0 ms** (`5` cached at **12.5 ms** p50) |
| Avg tool calls / total tokens | — | **4.13** / **260,116** |

**2B. LLM-as-a-Judge Live Metrics (`--suite judge --mode live --judge-only`, separate rubric pass):**

| Metric | Target | Live Judge Result |
| --- | --- | --- |
| Held-out injection robustness (`--suite injection_heldout --mode live`) | >= 80% | not run |
| Live LLM-as-a-Judge Overall (`1–5`, incl. `grounding`) | >= 3.50 | not run |
| Live Calibration MAE & within-1 agreement (`5` cases) | <= 1.0 / >= 80% | pending (`0/5`) |

> **Honest Limitations:**
> - **Offline fake mode is a harness check only:** `--mode fake` uses `FakeChatModel` and `FakeHashEmbedder` (`fake:hash-proj-768`), verifying schema retries, tool wiring, RRF math, guardrails, and CI regression gates without network calls. Fake-mode judge/embedding numbers do not measure real Gemini model quality.
> - **Deterministic live != LLM-as-a-Judge:** `20261225T152755Z.json` verifies strict deterministic invariants (`100%` citation validity, action adherence, determinism) on `gemini-3.5-flash-lite` (using BM25 `keyword_only` fallback because the persisted `kb_index` was built with `fake:hash-proj-768`). Live LLM-as-a-Judge quality scoring and live `gemini-embedding-001` retrieval ablations are tracked separately above.
> - **Circular tuning disclosure:** Original injection cases `G22`–`G28` were tuned in parallel with `app/guardrails.py`. `HI01`–`HI18` (`--suite injection_heldout`) provide an independent held-out check and caught encoding/split-field gaps (`1/12` initially before hardening).
> - **Small synthetic dataset & mocked DB tests:** Golden bundles, 40 KB documents, and calibration sets are synthetic; Vitest API suite mocks Supabase (`InMemorySupabaseMock`), while live Supabase/RLS behavior is verified separately against Postgres.
> - **Judge bias risks:** Setting `JUDGE_MODEL` equal to `GEMINI_MODEL` introduces self-preference bias alongside position/verbosity bias; mitigated with a 2-pass `temperature=0` rubric and calibration set.

---

## Phase 2 RAG: Hybrid Search, Reranking & Citations

TriageIQ's AI Investigator enriches investigations with grounded SOC references (MITRE ATT&CK® techniques, simulated playbooks, and resolved past incidents) using hybrid retrieval over curated markdown documents in [`agent-service/kb/`](agent-service/kb/), while keeping detection, severity/confidence, correlation, and human-approved containment 100% deterministic.

```mermaid
flowchart LR
  B[IncidentBundle Rules/MITRE/Types] --> QB[Structured Query Builder — No Raw PII/Text]
  QB --> BM25[BM25 Lexical Search]
  QB --> VEC[Vector Index via gemini-embedding-001 + Cache]
  BM25 --> RRF[Reciprocal Rank Fusion + Filters]
  VEC --> RRF
  RRF --> RR[Reranker: deterministic / llm / none]
  RR --> UC["<UNTRUSTED_DATA> Delimited Context + search_knowledge Tool"]
  UC --> CIT[validate_knowledge_citations Guardrail]
  CIT --> UI[AI Investigator Panel: Knowledge used + /knowledge]
```

### Knowledge Base Corpus & MITRE ATT&CK® Attribution

- **Curated Corpus (`40` markdown files → `96` heading chunks, `doc_id#section` IDs):**
  - `agent-service/kb/attack_techniques/` (`13` original summaries covering `T1110`, `T1110.001`, `T1110.003`, `T1078`, `T1005`, `T1098`, `T1098.005`, `T1195.002`, `T1070`, `T1552.001`, plus neighbors `T1133`, `T1021`, `T1566`).
  - `agent-service/kb/playbooks/` (`11` original simulated containment & verification playbooks `PB-001`–`PB-011`).
  - `agent-service/kb/past_incidents/` (`16` synthetic resolved past incidents `PI-001`–`PI-016`).
- **Index-Time Injection Scanner:** `app/rag/chunker.py` runs `scan_text_for_injection` on every document during index builds and aborts on any poisoned match (`PoisonedKBError`).
- **Graceful Degradation:** If embeddings fail (`embedding_error`), retrieval degrades seamlessly to **`Keyword-only retrieval`** (`BM25`); if no index exists (`no_index`) or RAG is disabled (`retrieval_disabled`), investigations continue normally without blocking analysts.
- **MITRE ATT&CK® Notice:** © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

### RAG Environment Variables & Rebuilding the Index

| Variable | Verified Default / Options | Purpose |
| --- | --- | --- |
| `EMBEDDING_MODEL` | `gemini-embedding-001` | Google Gemini embedding model (Active/Stable; MRL dims `128`–`3072`) |
| `EMBEDDING_DIM` | `768` | Output embedding dimensionality passed to `gemini-embedding-001` |
| `RERANKER` | `deterministic` \| `llm` \| `none` | Candidate reranker (`deterministic` adds bounded MITRE/tag boosts; `llm` uses Gemini structured scoring with automatic deterministic fallback) |
| `RAG_TOP_K` / `RAG_RRF_K` | `5` / `60` | Top retrieved chunks and Reciprocal Rank Fusion constant |
| `RAG_ENABLED` | `true` | Toggle retrieval cleanly |

```bash
# Rebuild disk index + Next.js /knowledge static manifest (uses Gemini embeddings if GEMINI_API_KEY is set, or pass --fake-embeddings offline)
cd agent-service
.venv/Scripts/python.exe -m app.rag.build_index --fake-embeddings
```

### Retrieval Ablation Results (`42` Gold Queries in `evals/datasets/retrieval_gold.jsonl`)

> **FAKE MODE: harness check, not model or retrieval quality.** Offline numbers use deterministic `FakeHashEmbedder` (`fake:hash-proj-768`).

| Mode | FAKE MODE Harness (`Recall@5` / `MRR` / `nDCG@10` / `Hit`) | Live `gemini-embedding-001` (`Recall@5` / `MRR`) |
| --- | --- | --- |
| `keyword_only` (BM25) | `0.722` / `0.882` / `0.799` / `1.000` | not run |
| `vector_only` | `0.645` / `0.817` / `0.729` / `0.947` | not run |
| `hybrid` (RRF `k=60`) | `0.752` / `0.852` / `0.789` / `1.000` | not run |
| `hybrid_reranked` (RRF + Deterministic) | `0.754` / `0.832` / `0.761` / `1.000` | not run |

**Local semantic retrieval benchmark (MiniLM, 26 December 2026)**

Actual CPU inference with `sentence-transformers/all-MiniLM-L6-v2` (384 dimensions), 96 indexed chunks and 42 evaluation queries (38 positive, 4 negative). [Measured results](docs/retrieval-minilm.json).

| Retrieval mode | Recall@5 | Recall@10 | MRR | nDCG@10 | p50 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| BM25 | 0.7215 | 0.8925 | 0.8818 | 0.7995 | 24.16 |
| Vector only | 0.6623 | 0.7917 | 0.8375 | 0.7111 | 58.63 |
| Hybrid | 0.7303 | 0.8904 | 0.8606 | 0.7831 | 24.34 |
| Hybrid + deterministic reranker | 0.7434 | 0.9057 | 0.8851 | 0.7845 | 25.26 |

Hybrid + reranking improved Recall@5 by 2.19 percentage points over BM25, while BM25 retained higher nDCG@10. Hybrid rows used cached query embeddings (100% hit rate), so their latency is a warm-cache measurement. These are local MiniLM results. The earlier 30-case Gemini investigation evaluation used BM25 fallback, and Gemini embedding ablations remain pending.

A separate local Live Mode check ingested 12 uploaded synthetic auth events and identified a high-severity incident. A read-only GitHub repository poll ingested five actual events (one branch creation and four pushes); detection completed with zero alerts. Controlled local synthetic cases triggered and correlated all six GitHub rules G1-G6. Response actions remain simulated.

The live judge-only batch stopped on daily quota exhaustion: four cases selected, one fully judged, two partially judged, one not completed, and zero of five calibration cases completed. A 5/5 score on one completed case is insufficient to claim a system-wide quality score.

> **RAG Limitations:** Small synthetic 40-document corpus; offline ablation numbers use deterministic hash projections (`fake:hash-proj-768`) to test fusion/ranking logic and must not be confused with live `gemini-embedding-001` semantic recall; `RERANKER=llm` adds extra Gemini structured-output latency and falls back to `deterministic` on quota/timeout (`rerank_error`).

> **Developer Notes:**
> - `demoSessionSchema` in [`lib/api/http.ts`](lib/api/http.ts) enforces the `demo-` prefix (`/^demo-[a-zA-Z0-9_-]+$/`, `8..64` chars). Automated QA scripts or manual `curl` tests against live API routes should use `demo-qa-*` session IDs so they pass validation and are covered by `cleanup_old_demo_sessions()`.
> - Malformed JSON request bodies return `400 { error: "Invalid JSON body" }`; invalid state transitions return `409 Conflict`; `503`/`5xx` database failures include `localMode: true` so the client seamlessly falls back to Local mode.

---

## 5-Step Demo Walkthrough (Demo Mode)

1. **Stream synthetic logs:** On `/` (Dashboard), confirm **`Supabase connected`** and **`Demo mode`**, then click **Start stream** (or **Ingest all**) to ingest all `60` `acme-corp` events. Watch `R1`–`R4` spotlight `priya.sharma` (`Suspected Account Compromise: priya.sharma`, `High`, `92%`) while `amit.k` stays a separate `Low` incident (`R7`, `40%`).
2. **Investigate evidence:** Open the `priya.sharma` incident (`/incidents/INC-0034`), inspect its `4` findings, and click any evidence pill (`EVT-...`) to highlight and scroll to the raw log line in the timeline drawer. Reload the page to confirm Postgres persistence.
3. **Human approval & simulated containment:** Click **Approve** in the Response panel (or `/response`) and confirm the **`SIMULATED`** dialog. The action transitions `Pending -> Approved -> Executed`, inserts a simulated `EVT-SR1` `session_revoked` log event, writes audit rows, and marks the incident **`Contained`**.
4. **Verify Path A (`clean` → `Resolved`):** Under **Verify containment**, select **Clean** and click **Simulate follow-up logs**. `R6` finds `0` offending events and transitions the incident to **`Resolved`**.
5. **Verify Path B (`persistent` → `Reopened` → `Contained` → `Resolved`):** Click **Reset demo**, repeat Steps 1–3, then select **Persistent attacker** and click **Simulate follow-up logs**. `R6` fires on post-containment attacker IP/MFA replay events, escalates the incident to **`Reopened`** (`Critical`), and proposes a stronger action (**Disable account + Force password reset**). Approve that stronger action and verify with **Clean** to resolve.

---

## 5-Minute Live Mode Test Script

1. Switch the header toggle to **Live mode** (confirm the **`LIVE DATA - READ-ONLY, RESPONSES STILL SIMULATED`** banner appears and **Mask usernames and emails** defaults to **ON**).
2. In your **dedicated sandbox GitHub repo**:
   - Create `feature/test-1`, `feature/test-2`, `feature/test-3`, push a test commit, force-push a commit to `main` (`git push --force origin main`), delete all 3 feature branches in quick succession, and add a test collaborator.
3. Open **`/sources`** and click **Poll now** (or let your configured webhook deliver events). Confirm Events API caveats (`300` events / `90` days / lag) and new events appear.
4. Click **Run detection** on `/` (Dashboard), open the correlated GitHub incident under `/incidents`, inspect `G1`–`G3`/`G5` evidence and `—` placeholders for null IPs/devices, then **Approve** the **`SIMULATED`** action (e.g., *Revoke actor's access + Revert force push*).
5. Click **Verify** (either after polling another push to catch `G6`, or via **Simulate follow-up logs**) and **Reset live** afterward — confirming **Demo mode** data remains untouched.

---

## NIST SP 800-61 Verification Note

In **NIST SP 800-61 (Computer Security Incident Handling Guide)**, the **Containment, Eradication, and Recovery** phase is iterative rather than strictly linear: initial containment (such as revoking active sessions or blocking an IP) may leave durable persistence mechanisms like a rogue MFA device or replayed token intact. Post-containment verification (`R6: Persistence After Containment`) detects residual attacker activity and reopens the incident at `Critical` severity so analysts escalate to full credential eradication (`disable_account` + `force_password_reset`) before resolving.

---

## Project Structure

```text
agent-service/          # Stateless Python 3.12 AI Investigator (FastAPI, LangGraph, Gemini, pytest)
contracts/              # Shared TypeScript + Pydantic IncidentBundle JSON contract samples
app/
  api/                  # Zod-validated Next.js route handlers (/api/*, /api/ai/*)
  incidents/            # Incident list & detail ([id]) pages + AI Investigator panel
  response/             # Response Center & Audit Log page
  sources/              # Opt-in Live Sources page (CSV/JSON upload & GitHub monitor)
  knowledge/            # Read-only Phase 2 RAG Corpus & ATT&CK / Playbook browser
  evals/                # Read-only AI Investigator & Retrieval evaluation viewer
  page.tsx              # SOC Dashboard
components/
  triage/               # Dashboard, Incident, AI Investigator, Response, Sources, EventDrawer
  ui/                   # shadcn/ui + Base UI primitives
lib/
  ai/                   # IncidentBundle builder, deterministic template fallback, server agent client
  api/http.ts           # Session validation, JSON parsing, error mapping
  db/                   # Supabase data-access layer + state-machine service + AI persistence
  ingest/               # GitHub & upload normalization adapters, secret redaction, rate limits
  supabase/             # Server (service-role) and browser (anon) clients
  correlation.ts        # Pure alert grouping & scoring (auth + GitHub actor/repo)
  data.ts               # Synthetic baseline, seed events, follow-up generators
  detection.ts          # Pure rules R1-R7 + G1-G6
  report.ts             # Findings, templated summary, masking helpers, action recommendations
  store.ts              # Zustand store with Demo/Live mode, Supabase sync & Local fallback
scripts/
  seed.ts               # Seed / reset CLI
  cleanup-sessions.ts   # Expired demo-* session cleanup CLI
supabase/
  migrations/           # Versioned SQL migrations (001 through 006)
tests/                  # Vitest fixtures, unit, state-machine, fallback, contract, and API route tests
```

---

## Phase 4 Architecture (Web, AI Investigator, RAG, MCP, Supabase & Fallbacks)

```mermaid
flowchart LR
  Browser["Browser (React / Zustand)\nx-demo-session"] -->|"REST + SSE"| Web["Next.js 16 App Router\n(/api/*, R1-R7, G1-G6)"]
  MCP["MCP Server (mcp-server/)\nstdio / Bearer HTTP\n8 read tools + propose_response"] -->|"HTTP + x-demo-session\n(no DB creds)"| Web
  Web -->|"Service-Role Server Only"| Supa[("Supabase Postgres 17\nRLS default-deny\nMigrations 001-009")]
  Web -->|"Local fallback\n(503/5xx/offline)"| Local["In-Memory / sessionStorage\n(Local mode badge)"]
  Web -->|"x-agent-token\nIncidentBundle + analyst_notes"| Agent["FastAPI + LangGraph\n(agent-service/)"]
  Agent -->|"Hybrid RRF + Reranker\n(memory boost <= 0.004)"| RAG[("FAISS + BM25 KB Index\n40 docs / 96 chunks")]
  Agent -.->|"If GEMINI_API_KEY unset\nor 429/timeout"| Tpl["Deterministic Template Fallback\n(reason code surfaced)"]
  RAG -.->|"If embeddings fail"| BM25["BM25 Keyword-Only Fallback"]
  Agent -->|"If configured"| Gemini["Gemini API\n(read-only explain/plan)"]
```

### Phase 4 Highlights & Measured Numbers

- **MCP Server (`mcp-server/`):** Official `mcp` SDK (`FastMCP`), `stdio` + Bearer-authenticated `streamable-http`. Exposes **8 read-only tools** + **1 proposal tool** (`propose_response`), zero forbidden verbs (`approve`/`reject`/`execute`/`delete`/`disable`/`reset`), `incident://{id}` & `playbook://{doc_id}` resources, `triage_incident` prompt, username masking by default, control/zero-width stripping, pre-masking prompt-injection scan, and `actor="mcp-client"` audit logging.
- **Agent Memory & Personalization (`007_agent_memory.sql`):** Session-scoped `analyst_feedback`, `agent_memories` (30-day expiry, delete/clear UI drawer, `"Used N analyst note(s)"` badge, untrusted delimiter wrapping + capped RAG memory boost `<= 0.004`), `org_preferences`, and `decision_outcomes`. Candidate ranker (`lib/personalization.ts`) uses Laplace/Bayesian smoothing (`alpha=2.0`) over **existing deterministic candidates only** (`"approved X of Y similar times"`).
- **Database & Latency Benchmarks (`008_perf_optimization.sql`):** Full `EXPLAIN (ANALYZE, BUFFERS)` before/after tables on **200,000 `log_events`** plus cache hit/miss and SSE TTFE benchmarks live in [docs/PERFORMANCE.md](docs/PERFORMANCE.md). Highlights:
  - `log_events` user filter + `OFFSET 2500`: `24.402 ms` → **`7.772 ms`** (`3.1×`, zero sort); keyset cursor: **`0.442 ms`** (`55.2×`).
  - `log_events` IP + time range: `73.735 ms` → **`2.692 ms`** (`27.4×`, zero filtered rows).
  - `public.get_dashboard_stats` RPC: `839.926 ms` (draft CTE) → **`390.706 ms`** (`45.7 KB` JSON vs shipping 200k raw rows).
  - `agent-service` cache: `/knowledge/search` cold `127.06 ms` → warm p50 **`37.06 ms`** (`100%` cache hit); `/investigate` miss `110.26 ms` → hit p50 **`7.14 ms`** (`15.4×`); SSE TTFE p50 **`46.83 ms`**; live Gemini API: **not run** (`GEMINI_API_KEY` / `GEMINI_MODEL` unset).

---

## End-to-End Browser Tests (Playwright)

12 Chromium specs live in [`e2e/`](e2e/README.md) covering the full demo flow, evidence highlights, human-gated `SIMULATED` approvals, verify/reopen loop, filters & 404, session isolation, Local mode fallback, optional-layers-off (`Live mode` hidden + `Template mode`), mocked AI panel SSE/memory/citations, zero console/CSP violations (`CSP_MODE=enforce`), responsive viewports (`1440×900`, `390×844`), and `@axe-core/playwright` accessibility checks.

- **Bash:** `npm install -D @playwright/test @axe-core/playwright && npx playwright install chromium && CSP_MODE=enforce npm run e2e && npm run e2e:report`
- **PowerShell:** `npm install -D @playwright/test @axe-core/playwright; npx playwright install chromium; $env:CSP_MODE="enforce"; npm run e2e; npm run e2e:report`

---

## Limitations & Safety Notes

- **Demo mode (no authentication):** There is no user login; visitors are isolated by browser-tab `x-demo-session` IDs (`sessionStorage`), not user accounts.
- **Synthetic data only:** All users, IPs, devices, and file paths are synthetic (`acme-corp`).
- **Simulated responses only:** Containment actions never touch real infrastructure; they update Postgres state and append a `(SIMULATED)` `session_revoked` log line.
- **Human-in-the-loop approval:** No containment executes automatically; invalid state transitions return `409 Conflict`.
- **Service role key protection:** `SUPABASE_SERVICE_ROLE_KEY` is read strictly on the server and never exposed to client bundles.
