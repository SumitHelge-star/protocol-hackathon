# TriageIQ — Protocol 03 ("Hostile Takeover")

An AI-assisted cybersecurity incident triage and human-gated simulated response platform built with **Next.js 16 (App Router)**, **TypeScript**, **Tailwind CSS**, **shadcn/ui**, and **Supabase (Postgres)**.

TriageIQ ingests raw authentication, VPN, MFA, and file-server telemetry for a synthetic organization (`acme-corp`), runs deterministic detection rules (`R1`–`R7`), correlates related alerts into evidence-linked incidents, enforces explicit human approval before executing simulated containment, and verifies post-containment logs to catch attacker persistence (`R6`).

- **Live Demo (Vercel):** https://protocol-hackathon.vercel.app
- **GitHub Repository:** https://github.com/SumitHelge-star/protocol-hackathon

---

## Table of Contents

1. [Key Features](#key-features)
2. [Architecture](#architecture)
3. [Prerequisites](#prerequisites)
4. [Local Project Setup (Step-by-Step)](#local-project-setup-step-by-step)
5. [Deploying to Vercel](#deploying-to-vercel)
6. [Available NPM Scripts](#available-npm-scripts)
7. [Per-Session Isolation](#per-session-isolation)
8. [Detection Rules (`R1`–`R7`) & Correlation](#detection-rules-r1r7--correlation)
9. [API Routes Reference](#api-routes-reference)
10. [5-Step Demo Walkthrough](#5-step-demo-walkthrough)
11. [NIST SP 800-61 Verification Note](#nist-sp-800-61-verification-note)
12. [Project Structure](#project-structure)
13. [Limitations & Safety Notes](#limitations--safety-notes)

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
  UI["Next.js App Router UI\n(x-demo-session in sessionStorage)"] -->|"SWR + fetch\nx-demo-session header"| API["Next.js Route Handlers\n(/api/* + Zod validation)"]
  UI -.->|"Automatic fallback on 503/5xx\n(Switched to Local mode)"| Local["Local Mode\n(Zustand + sessionStorage)"]
  API -->|"Pure functions\nR1-R7, Correlation, Findings"| Lib["lib/detection.ts\nlib/correlation.ts\nlib/report.ts"]
  API -->|"Tenant-scoped lib/db/*\nSUPABASE_SERVICE_ROLE_KEY"| DB["Supabase Postgres\n(Composite PK org+id, RLS, audit triggers)"]
```

- **Pure business logic:** Detection (`lib/detection.ts`), correlation (`lib/correlation.ts`), and findings/summary generation (`lib/report.ts`) stay pure TypeScript functions executed server-side.
- **Server-only database access:** All Postgres reads/writes go through `lib/supabase/server.ts` using `SUPABASE_SERVICE_ROLE_KEY`. Every table has Row Level Security (RLS) enabled with default-deny for `anon` and `authenticated`.

---

## Prerequisites

- **Node.js** `20+` (tested on `v24.19.0`)
- **pnpm** `12.x` via Corepack (`corepack enable`) **or** **npm** `10+`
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

## Detection Rules (`R1`–`R7`) & Correlation

| Rule | Name | Severity | MITRE ATT&CK | Trigger Summary |
| --- | --- | --- | --- | --- |
| `R1` | Brute Force Success | High | `T1110` Brute Force | `>= 5` `login_failed` events for a user from one IP within 10 min followed by `login_success` (`+5` confidence if IP/country is new for user) |
| `R2` | Unusual Login Location/IP | Medium | `T1078` Valid Accounts | `login_success` from a country or IP not in the user's baseline |
| `R3` | Sensitive File Access After Suspicious Login | High | `T1005` Data from Local System | `file_access` on a `payroll`, `hr`, or `legal` path within 30 min after `R1` or `R2` fired for the same user |
| `R4` | New MFA Device From Suspicious Session | High | `T1098.005` Device Registration | `mfa_device_registered` from an IP flagged by `R1` or `R2` |
| `R5` | Password Spraying | Medium | `T1110.003` Password Spraying | One IP with `login_failed` across `>= 3` distinct users within 10 min |
| `R6` | Persistence After Containment | Critical | `T1078` Valid Accounts | Any `login_success` or `file_access` from an IP or device tied to a contained incident after `contained_at` |
| `R7` | Repeated Failed Logins (Below Threshold) | Low | `T1110.001` Password Guessing | `2–4` `login_failed` events for a user from one IP within 10 min followed by `login_success` (auxiliary low-signal rule; never escalated on its own) |

### How Correlation Works

Implemented as a pure function in [`lib/correlation.ts`](lib/correlation.ts) (`correlateAlerts`):
- Alerts are sorted chronologically by timestamp (breaking ties by `ruleId`).
- An alert joins an existing group if it shares a **`user`**, **`ip`**, or **`device`** with that group and falls within a **60-minute window** (`SIXTY_MIN`) of the group's most recent alert; otherwise it starts a new incident group.
- **Incident ID & title:** Derived from the group's earliest evidence event (`INC-0034` for `priya.sharma`, `INC-0018` for `amit.k`) and highest-priority rule pattern. When alerts from multiple users merge via a shared IP/device, the UI displays all involved users (e.g., `priya.sharma +1`).
- **Severity & confidence:** Incident severity equals the maximum severity among its alerts; confidence is the severity-weighted average plus `+10` when `>= 3` distinct rules fire, capped at `99`.

---

## API Routes Reference

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/api/events` | Paged active log events (`?from&to&user&ip&severity&limit&offset`) scoped to `x-demo-session` |
| `POST` | `/api/detect` | Runs pure rules `R1`–`R7` over active session events (idempotent) and persists `alerts` + `alert_events` |
| `POST` | `/api/correlate` | Groups alerts into `incidents`, persists `findings` + `finding_events`, and proposes `Pending` `response_actions` |
| `GET` | `/api/incidents` | Lists correlated incidents, alerts, and response actions for the caller's session |
| `GET` | `/api/incidents/[id]` | Full incident bundle: alerts, findings with evidence event IDs, timeline events, actions, audit log, verification runs |
| `POST` | `/api/incidents/[id]/propose` | Proposes a new `Pending` action for an `Open` or `Reopened` incident |
| `POST` | `/api/actions/[id]/approve` | Requires valid `x-demo-session`; transitions `Pending -> Approved -> Executed`, writes `session_revoked` event, sets incident to `Contained` |
| `POST` | `/api/actions/[id]/reject` | Requires valid `x-demo-session`; transitions `Pending -> Rejected`, keeps incident `Open`, writes `audit_log` |
| `POST` | `/api/incidents/[id]/verify` | Activates `clean` or `persistent` follow-up batch, re-runs detection (`R6`), marks `Resolved` or `Reopened` (`Critical`) |
| `GET` | `/api/actions` | Lists response actions for the session (supports optional `?status=Pending\|Approved\|Rejected\|Executed`) |
| `GET` | `/api/audit` | Lists chronological `audit_log` entries for the session |
| `GET` | `/api/stats` | Returns Supabase connectivity status, session org, counts, severity breakdown, and 5-minute buckets |
| `POST` | `/api/demo/reset` | Requires valid `x-demo-session`; clears only the caller's session rows and re-seeds from `template` |

> **Developer Notes:**
> - `demoSessionSchema` in [`lib/api/http.ts`](lib/api/http.ts) enforces the `demo-` prefix (`/^demo-[a-zA-Z0-9_-]+$/`, `8..64` chars). Automated QA scripts or manual `curl` tests against live API routes should use `demo-qa-*` session IDs so they pass validation and are covered by `cleanup_old_demo_sessions()`.
> - Malformed JSON request bodies return `400 { error: "Invalid JSON body" }`; invalid state transitions return `409 Conflict`; `503`/`5xx` database failures include `localMode: true` so the client seamlessly falls back to Local mode.

---

## 5-Step Demo Walkthrough

1. **Stream synthetic logs:** On `/` (Dashboard), confirm **`Supabase connected`**, then click **Start stream** (or **Ingest all**) to ingest all `60` `acme-corp` events. Watch `R1`–`R4` spotlight `priya.sharma` (`Suspected Account Compromise: priya.sharma`, `High`, `92%`) while `amit.k` stays a separate `Low` incident (`R7`, `40%`).
2. **Investigate evidence:** Open the `priya.sharma` incident (`/incidents/INC-0034`), inspect its `4` findings, and click any evidence pill (`EVT-...`) to highlight and scroll to the raw log line in the timeline drawer. Reload the page to confirm Postgres persistence.
3. **Human approval & simulated containment:** Click **Approve** in the Response panel (or `/response`) and confirm the **`SIMULATED`** dialog. The action transitions `Pending -> Approved -> Executed`, inserts a simulated `EVT-SR1` `session_revoked` log event, writes audit rows, and marks the incident **`Contained`**.
4. **Verify Path A (`clean` → `Resolved`):** Under **Verify containment**, select **Clean** and click **Simulate follow-up logs**. `R6` finds `0` offending events and transitions the incident to **`Resolved`**.
5. **Verify Path B (`persistent` → `Reopened` → `Contained` → `Resolved`):** Click **Reset demo**, repeat Steps 1–3, then select **Persistent attacker** and click **Simulate follow-up logs**. `R6` fires on post-containment attacker IP/MFA replay events, escalates the incident to **`Reopened`** (`Critical`), and proposes a stronger action (**Disable account + Force password reset**). Approve that stronger action and verify with **Clean** to resolve.

---

## NIST SP 800-61 Verification Note

In **NIST SP 800-61 (Computer Security Incident Handling Guide)**, the **Containment, Eradication, and Recovery** phase is iterative rather than strictly linear: initial containment (such as revoking active sessions or blocking an IP) may leave durable persistence mechanisms like a rogue MFA device or replayed token intact. Post-containment verification (`R6: Persistence After Containment`) detects residual attacker activity and reopens the incident at `Critical` severity so analysts escalate to full credential eradication (`disable_account` + `force_password_reset`) before resolving.

---

## Project Structure

```text
app/
  api/                  # Zod-validated Next.js route handlers (/api/*)
  incidents/            # Incident list & detail ([id]) pages
  response/             # Response Center & Audit Log page
  page.tsx              # SOC Dashboard
components/
  triage/               # Dashboard, Incident, Response, EventDrawer, BackendSync
  ui/                   # shadcn/ui + Base UI primitives
lib/
  api/http.ts           # Session validation, JSON parsing, error mapping
  db/                   # Supabase data-access layer + state-machine service
  supabase/             # Server (service-role) and browser (anon) clients
  correlation.ts        # Pure alert grouping & scoring
  data.ts               # Synthetic baseline, seed events, follow-up generators
  detection.ts          # Pure rules R1-R7
  report.ts             # Findings, templated summary, action recommendations
  store.ts              # Zustand store with Supabase sync & Local mode fallback
scripts/
  seed.ts               # Seed / reset CLI
  cleanup-sessions.ts   # Expired demo-* session cleanup CLI
supabase/
  migrations/           # Versioned SQL migrations (001 through 004)
tests/                  # Vitest unit, state-machine, fallback, and API route tests
```

---

## Limitations & Safety Notes

- **Demo mode (no authentication):** There is no user login; visitors are isolated by browser-tab `x-demo-session` IDs (`sessionStorage`), not user accounts.
- **Synthetic data only:** All users, IPs, devices, and file paths are synthetic (`acme-corp`).
- **Simulated responses only:** Containment actions never touch real infrastructure; they update Postgres state and append a `(SIMULATED)` `session_revoked` log line.
- **Human-in-the-loop approval:** No containment executes automatically; invalid state transitions return `409 Conflict`.
- **Service role key protection:** `SUPABASE_SERVICE_ROLE_KEY` is read strictly on the server and never exposed to client bundles.
