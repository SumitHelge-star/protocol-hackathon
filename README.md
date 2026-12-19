# TriageIQ — Protocol 03 ("Hostile Takeover")

Cybersecurity incident triage and human-gated simulated response prototype built with Next.js 16, TypeScript, Tailwind CSS, shadcn/ui, and Supabase (Postgres).

## Architecture

```mermaid
flowchart LR
  UI["Next.js App Router UI\n(x-demo-session in sessionStorage)"] -->|"SWR + fetch\nx-demo-session header"| API["Next.js Route Handlers\n(/api/* + Zod validation)"]
  UI -.->|"Automatic fallback\nif Supabase unavailable"| Local["Local Mode\n(Zustand + sessionStorage)"]
  API -->|"Pure functions\nR1-R7, Correlation, Findings"| Lib["lib/detection.ts\nlib/correlation.ts\nlib/report.ts"]
  API -->|"Tenant-scoped lib/db/*\nSUPABASE_SERVICE_ROLE_KEY"| DB["Supabase Postgres\n(Composite PK org+id, RLS, audit triggers)"]
```

- **Pure detection & correlation:** Rules `R1`–`R7`, alert correlation, finding generation, and summary templates remain pure TypeScript functions in `lib/`.
- **Server-only Supabase access:** All database reads/writes happen server-side via [lib/supabase/server.ts](lib/supabase/server.ts) using `SUPABASE_SERVICE_ROLE_KEY`. Every table has Row Level Security (RLS) enabled with default-deny for `anon` and `authenticated`.
- **Graceful fallback:** If Supabase env vars are missing, a route returns `503`/`5xx`, or a network call fails, the UI automatically switches to in-memory/`sessionStorage` mode (`Switched to Local mode` toast) and displays **`Local mode`** in the header instead of **`Supabase connected`**. Validation/state-machine errors (`400`, `404`, `409`) remain surfaced normally.

## Per-Session Isolation

- On first visit in a browser tab, [lib/demo-session.ts](lib/demo-session.ts) generates a random session ID (`demo-<short-uuid>`), stores it in `sessionStorage`, and attaches it via the `x-demo-session` header on every API request.
- The server validates `x-demo-session` with Zod (`/^demo-[a-zA-Z0-9_-]+$/`, length `8..64`). Read/detect routes fall back to `TRIAGEIQ_DEFAULT_ORG` (`acme-corp`) only when the header is absent; mutating control routes (`/api/demo/reset`, `/api/actions/[id]/approve`, `/api/actions/[id]/reject`) require a valid `x-demo-session` header and return `400` if missing or malformed.
- Every Postgres primary key and foreign key is scoped by `(org, id)`, and `demo_sessions` tracks active sessions. On the first API call from a new session ID, `ensureSessionSeeded` lazily clones the 60 active `initial` events and 8 inactive follow-up template events from the immutable `template` org via an idempotent upsert—without wiping existing data on reload or affecting other visitors.
- **Session cleanup (>24h):** Migration `004_per_session_isolation.sql` provides `public.cleanup_old_demo_sessions(max_age interval default interval '24 hours')` (and `npm run cleanup-sessions`). It is not scheduled automatically; run it manually or via `pg_cron` to purge expired `demo-%` sessions while preserving `template` and `acme-corp`.

## Supabase Setup (Local)

1. **Create a Supabase project** (e.g., `hacka-v0` in `ap-south-1`).
2. **Apply migrations** in `supabase/migrations/` in order:
   - `001_initial_schema.sql`
   - `002_audit_triggers.sql`
   - `003_harden_audit_trigger.sql`
   - `004_per_session_isolation.sql`
3. **Configure `.env.local`** (copy from `.env.example`):
   ```env
   NEXT_PUBLIC_SUPABASE_URL=https://your-project-ref.supabase.co
   NEXT_PUBLIC_SUPABASE_ANON_KEY=your-anon-or-publishable-key
   SUPABASE_SERVICE_ROLE_KEY=your-service-role-key
   TRIAGEIQ_DEFAULT_ORG=acme-corp
   ```
4. **Install dependencies and seed template + default rows:**
   ```bash
   npm install
   npm run seed
   ```
   Optional maintenance commands:
   ```bash
   npm run reset-demo        # resets only TRIAGEIQ_DEFAULT_ORG ("acme-corp")
   npm run cleanup-sessions  # deletes demo-* sessions older than 24h
   ```
5. **Run locally:**
   ```bash
   npm run dev
   ```

## Vercel Deployment Steps

1. Import the GitHub repository into **Vercel**.
2. In **Project Settings → Environment Variables**, add the following variables for **both Production and Preview** environments:
   - `NEXT_PUBLIC_SUPABASE_URL` — your Supabase project URL (`https://your-project-ref.supabase.co`)
   - `NEXT_PUBLIC_SUPABASE_ANON_KEY` — your Supabase anon / publishable key
   - `SUPABASE_SERVICE_ROLE_KEY` — your Supabase `service_role` secret key (**CRITICAL: do NOT add a `NEXT_PUBLIC_` prefix** so it is never exposed to the browser)
   - `TRIAGEIQ_DEFAULT_ORG` — `acme-corp`
3. Deploy (build command `npm run build`). Because font stacks do not require build-time network fetches, builds succeed reliably in offline/CI/Vercel environments.
4. Run `npm run seed` once against the target Supabase database (or let the first session request bootstrap the `template` rows automatically).

## Detection Rules (`R1`–`R7`)

| Rule | Name | Severity | MITRE ATT&CK | Trigger Summary |
| --- | --- | --- | --- | --- |
| `R1` | Brute Force Success | High | `T1110` Brute Force | `>= 5` `login_failed` events for a user from one IP within 10 min followed by `login_success` (`+5` confidence if IP/country is new for user) |
| `R2` | Unusual Login Location/IP | Medium | `T1078` Valid Accounts | `login_success` from a country or IP not in the user's baseline |
| `R3` | Sensitive File Access After Suspicious Login | High | `T1005` Data from Local System | `file_access` on a `payroll`, `hr`, or `legal` path within 30 min after `R1` or `R2` fired for the same user |
| `R4` | New MFA Device From Suspicious Session | High | `T1098.005` Device Registration | `mfa_device_registered` from an IP flagged by `R1` or `R2` |
| `R5` | Password Spraying | Medium | `T1110.003` Password Spraying | One IP with `login_failed` across `>= 3` distinct users within 10 min |
| `R6` | Persistence After Containment | Critical | `T1078` Valid Accounts | Any `login_success` or `file_access` from an IP or device tied to a contained incident after `contained_at` |
| `R7` | Repeated Failed Logins (Below Threshold) | Low | `T1110.001` Password Guessing | `2–4` `login_failed` events for a user from one IP within 10 min followed by `login_success` (auxiliary low-signal rule; never escalated on its own) |

## How Correlation Works

Implemented as a pure function in [lib/correlation.ts](lib/correlation.ts) (`correlateAlerts`):
- Alerts are sorted chronologically by timestamp (breaking ties by `ruleId`).
- An alert joins an existing group if it shares a **`user`**, **`ip`**, or **`device`** with that group and falls within a **60-minute window** (`SIXTY_MIN`) of the group's most recent alert; otherwise it starts a new incident group.
- **Incident ID & title:** Derived from the group's earliest evidence event (`INC-0034` for `priya.sharma`, `INC-0018` for `amit.k`) and highest-priority rule pattern (`Suspected Account Compromise: <user>`, `Password Spraying from <ip>`, `Unusual Login Location: <user>`, or `Repeated Failed Logins: <user>`).
- **Severity & confidence:** Incident severity is the maximum severity among its alerts; confidence is the severity-weighted average of alert confidence plus `+10` when `>= 3` distinct rules fire, capped at `99`.

## API Routes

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

## 5-Step Demo Script

1. **Stream synthetic logs:** On `/` (Dashboard), confirm the header shows **`Supabase connected`**, then click **Start stream** (or **Ingest all**) to ingest the 60 `acme-corp` events. Watch `R1`–`R4` fire on `priya.sharma` (`Suspected Account Compromise: priya.sharma`) while `amit.k` stays a separate `Low` incident (`R7`).
2. **Investigate evidence:** Open the `priya.sharma` incident (e.g., `/incidents/INC-0034`), inspect the correlated findings, and click any evidence pill (`EVT-...`) to highlight and inspect the raw log line in the timeline drawer. Reload the page to confirm Postgres persistence.
3. **Human approval & simulated containment:** Click **Approve** (`analyst.oncall`) in the Response panel (or `/response`) and confirm the **`SIMULATED`** action dialog. The action transitions `Pending -> Approved -> Executed`, inserts a simulated `EVT-SR1` `session_revoked` event, and marks the incident **Contained**.
4. **Verify Path A (`clean` → `Resolved`):** Under **Verify containment**, select **Clean** and click **Simulate follow-up logs**. `R6` finds no attacker activity and transitions the incident to **Resolved**.
5. **Verify Path B (`persistent` → `Reopened` → `Contained` → `Resolved`):** Click **Reset demo**, repeat Steps 1–3, then select **Persistent attacker** and click **Simulate follow-up logs**. `R6` fires on post-containment attacker IP/MFA replay events, escalates the incident to **Reopened** (`Critical`), and proposes a stronger action (**Disable account + Force password reset**). Approve that stronger action and verify with **Clean** to resolve.

## Developer Notes

- **Session ID format:** `demoSessionSchema` in [lib/api/http.ts](lib/api/http.ts) enforces the strict `demo-` prefix (`/^demo-[a-zA-Z0-9_-]+$/`, `8..64` chars). Automated QA scripts or manual `curl` tests against live API routes should use `demo-qa-*` session IDs so they pass validation and are automatically covered by `cleanup_old_demo_sessions()`.
- **JSON error handling:** Malformed JSON request bodies return `400 { error: "Invalid JSON body" }` instead of `500`.

## NIST SP 800-61 Note: Why Verify Can Reopen an Incident

In **NIST SP 800-61 (Computer Security Incident Handling Guide)**, the **Containment, Eradication, and Recovery** phase is iterative rather than strictly linear: initial containment (such as revoking active sessions or blocking an IP) may not remove durable persistence mechanisms like a rogue MFA device or stolen token. Post-containment monitoring and verification (`R6: Persistence After Containment`) detect residual attacker activity and reopen the incident at `Critical` severity so analysts escalate from session revocation to full credential eradication (`disable_account` + `force_password_reset`) before closing the incident.

## Limitations & Safety Notes

- **Demo mode (no authentication):** There is no user login; visitors are isolated by browser-tab `x-demo-session` IDs (`sessionStorage`), not user accounts.
- **Synthetic data only:** All users, IPs, devices, and file paths are synthetic (`acme-corp`).
- **Simulated responses only:** Containment actions never touch real infrastructure; they update Postgres state and append a `(SIMULATED)` `session_revoked` log line.
- **Human-in-the-loop approval:** No containment executes automatically; invalid state transitions return `409 Conflict`.
- **Service role key protection:** `SUPABASE_SERVICE_ROLE_KEY` is read strictly on the server and never exposed to client bundles.
