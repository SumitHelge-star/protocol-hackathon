# TriageIQ — Panel Demo Script & Talk Track (8 Minutes)

> **Target runtime (Sections 1–4):** `8:00` total  
> **Style:** Podcast-host energy. Short, punchy sentences. Direct `"you"` address. `(pause)` marks beat-long pauses for emphasis.  
> **Verified figures:** All counts, IDs, rules, and timings below come directly from the live rehearsal on `http://localhost:3000` (Supabase project `hacka-v0`) and `npm test`.

---

## 1. The Hook & Problem Statement (`0:00 – 0:30` · 30s)

**Say:**
Picture a Monday morning in a mid-sized SOC. You have 60 seconds to figure out if an alert is a sleepy engineer who mistyped their password... or an attacker already walking out the door with your payroll spreadsheet. (pause)

Most tools bury you in raw log lines—or worse, promise "autonomous AI" that locks out your CEO on a false positive. (pause)

Meet **TriageIQ**. It turns raw telemetry into one evidence-linked incident, enforces human approval before a single simulated action runs, and actually **verifies** whether the containment held. Let's watch it catch a hostile takeover in real time.

---

## 2. Live Demo Walkthrough (`0:30 – 6:00` · 5m 30s)

### Step 1: Confirm Live Postgres & Stream the Telemetry (`0:30 – 1:15` · 45s)
- **What to click:** Point to the header badges (**`Supabase connected`** and **`SYNTHETIC DATA - SIMULATED RESPONSES`**). Click **`Start stream`** for 3–4 seconds so a few rows scroll in, then click **`Ingest all`**.
- **Key number / fact to point at:** `0/60` → **`60/60` seed events ingested** (including `9` failed logins out of `60` events).
- **Say:**
  Watch the top bar first. We're live on Supabase Postgres, and every session gets its own isolated tenant ID so nobody steps on anyone else's demo. (pause) Now I'll hit **Start stream**... and let's fast-forward with **Ingest all**. Sixty synthetic events for `acme-corp` just landed in Postgres. Instantly, the dashboard spotlights one High-severity incident—and keeps noise separate.

### Step 2: Show False-Positive Separation on `/incidents` (`1:15 – 1:55` · 40s)
- **What to click:** Click **`Incidents`** in the left sidebar. Point at the two rows (and optionally show the **`Search`**, **`Severity`**, and **`Status`** filters).
- **Key number / fact to point at:** Exactly **2 incidents**:
  - **`INC-0034`** — `Suspected Account Compromise: priya.sharma` (`High`, `92%` confidence, `Awaiting Approval`, `4` alerts)
  - **`INC-0018`** — `Repeated Failed Logins: amit.k` (`Low`, `40%` confidence, `Open`, `1` alert `R7`)
- **Say:**
  Look at what the correlation engine did here. Two users had failed logins. `amit.k` mistyped his password twice from his usual laptop in India—that's rule **R7**, `40%` confidence, Low severity, left **`Open`** with no disruption. (pause) Meanwhile, `priya.sharma` got hammered from Romania (`185.220.101.47`) and lit up four rules at once—`92%` confidence, **`Awaiting Approval`**. Two users, completely separated.

### Step 3: Investigate Evidence & MITRE Chain on `INC-0034` (`1:55 – 2:55` · 60s)
- **What to click:** Click **`INC-0034`** (`Suspected Account Compromise: priya.sharma`). Click an evidence pill like **`EVT-0043`** or **`EVT-0046`**, then click a timeline row (`EVT-0034` or `EVT-0053`) to open the details drawer (and hit `Esc` to close it).
- **Key number / fact to point at:** `4` findings (`R1` `T1110`, `R2` `T1078`, `R4` `T1098.005`, `R3` `T1005`), **`12` timeline events** from `EVT-0034` (`09:14:00 UTC`) to `EVT-0053` (`09:36:51 UTC`, reading `/finance/payroll_2026.xlsx`, `/hr/employee_records.csv`, and `/legal/contracts_q4.zip`).
- **Say:**
  Every single finding is pinned to raw log evidence—zero black-box guesses. (pause) Look at the chain on `priya.sharma`: **R1** sees 7 failed logins then a success (`90%` confidence). **R2** flags the new IP in Romania. **R4** catches a rogue MFA device, `pixel-unknown`, registered from that same IP. And **R3** catches three sensitive reads ending with `contracts_q4.zip`. (pause) Click any evidence pill—like `EVT-0046`—and it jumps you straight to the exact log line.

### Step 4: Human-Gated Approval & Simulated Containment (`2:55 – 3:50` · 55s)
- **What to click:** In the **Response** panel (or **`Response Center`**), click **`Approve`** on `ACT-0034-01`. Pause on the AlertDialog, point out the **`SIMULATED`** warning, then click **`Approve (Simulated)`**. Briefly click **`Response Center`** to show the **`Audit log`**.
- **Key number / fact to point at:** Confirmation dialog: `"This is a SIMULATED action. Nothing real will change. Approve?"` · Action transitions `Pending -> Approved -> Executed` · Writes **`EVT-SR1`** (`session_revoked`, `all_sessions+ip_block`) · Incident becomes **`Contained`** · `7` audit entries recorded.
- **Say:**
  Now here's our safety rule: nothing executes without a human click. (pause) When I click **Approve**, you get an explicit **SIMULATED** confirmation gate showing the exact action, target, and incident. I confirm as `analyst.oncall`. Behind the scenes, Postgres enforces the state machine—duplicate approvals get rejected with HTTP `409`—and writes a simulated `EVT-SR1` `session_revoked` event plus an immutable audit trail. `INC-0034` is now **`Contained`**.

### Step 5: Verify Containment — Catching Persistence (`3:50 – 5:00` · 70s)
- **What to click:** Back on **`INC-0034`**, under **Verify containment**, select **`Persistent attacker`** and click **`Simulate follow-up logs`**.
- **Key number / fact to point at:** `4` follow-up events (`EVT-F101`–`EVT-F104`) · **`ALR-R6-F102` (`R6 Persistence After Containment`, `Critical`, `95%` confidence, `T1078`)** matches `EVT-F102` & `EVT-F103` · Incident flips to **`Reopened`** & **`Critical`** (`93%` confidence) · Stronger Pending action **`ACT-0034-02`** (`Disable account` + `Force password reset`) proposed.
- **Say:**
  Most demos stop at "Contained" and call it a day. Real attackers don't. (pause) Under NIST SP 800-61, containment isn't done until you verify it held. Let's pick **Persistent attacker** and click **Simulate follow-up logs**. Watch what happens: even after we revoked sessions, that rogue `pixel-unknown` MFA device and token replay came right back on `EVT-F102` and `EVT-F103`. Rule **R6** fires at **Critical** severity (`95%` confidence), **reopens** `INC-0034`, and escalates the recommendation to **`Disable account` + `Force password reset`**.

### Step 6: Escalate, Re-Verify Clean & Resolve (`5:00 – 6:00` · 60s)
- **What to click:** Click **`Approve`** → **`Approve (Simulated)`** on `ACT-0034-02`. Then under **Verify containment**, select **`Clean`** and click **`Simulate follow-up logs`**.
- **Key number / fact to point at:** Writes **`EVT-SR2`** (`account_disabled+password_reset`) · Clean batch (`EVT-F201`–`EVT-F204`) has **`0` offending events** · Incident transitions to **`Resolved`**.
- **Say:**
  We approve the stronger containment—`EVT-SR2` locks the account and resets the password. Now we verify again with **Clean**. Four normal user events come in, zero rules fire, and `INC-0034` moves cleanly to **`Resolved`**. (pause) That's the complete loop: detect, correlate, investigate, approve, verify, escalate, and close.

---

## 3. The 90-Second Proof Segment (`6:00 – 7:30` · 1m 30s)

- **What to run in the terminal:**
  ```bash
  npm run typecheck && npm run lint && npm test
  ```
- **What to say while it runs:**
  Anyone can build a pretty hackathon UI that works once on stage. Let's prove the engine underneath doesn't cut corners. (pause) I'm running three gates right now: strict TypeScript checking, ESLint, and our Vitest suite.
- **How to explain the real results honestly (point to the terminal output):**
  Look at those numbers: `typecheck` passes with zero errors, `lint` passes with zero warnings, and `npm test` runs **`4` test files, `15` tests in `1.10 seconds`**—all green:
  1. `detection-correlation.test.ts` (`4` tests) tests pure rules `R1`–`R7` on the `60` synthetic events.
  2. `state-machine.test.ts` (`3` tests) proves `Open` → `Contained` → `Reopened` → `Resolved`, `409` invalid-transition blocks, and two-session isolation.
  3. `api-routes.test.ts` (`5` tests) tests our Next.js routes, Zod `400` validation, and status filtering.
  4. `store-fallback.test.ts` (`3` tests) proves the UI falls back to Local mode on `500`/`503` outages without losing your click.
  (pause) And to be 100% transparent: those 15 fast Vitest tests run against an in-memory mocked Supabase client so they finish in a second, and we verified the live `hacka-v0` Postgres database, RLS policies, and 5-way concurrent approvals separately in our end-to-end API suite.

---

## 4. The 30-Second Close (`7:30 – 8:00` · 30s)

**Say:**
If you remember three things about **TriageIQ**, make it these:
1. **Evidence first:** Every finding pins to exact raw log lines and MITRE ATT&CK IDs—so analysts trust what they see.
2. **Human-gated by design:** Nothing executes without an explicit simulated approval, enforced by Postgres state-machine guards and an immutable audit log.
3. **Closed-loop verification:** Containment isn't the finish line—**R6** checks whether the attacker came back and reopens the incident until the foothold is actually gone. (pause) Thanks—we'd love your questions.

---

## 5. Plan B: Stage Failure Playbook

### (a) Supabase is down or unreachable (`Local mode` badge / `"Switched to Local mode"` toast)
- **What happens:** The header pill flips to **`Local mode`** and a `"Switched to Local mode"` toast appears; the app keeps running via `sessionStorage`.
- **Exact action:** Do NOT panic or refresh repeatedly. Keep clicking through the exact same buttons (`Ingest all`, `Approve`, `Simulate follow-up logs`).
- **Exact words:** *"Notice that toast right there—'Switched to Local mode'. We built a circuit breaker so if the cloud database drops on stage, TriageIQ degrades smoothly to in-browser state without dropping a single analyst action."*

### (b) A button / page feels slow (rehearsal timings: first `Reset demo` took `9.3s`, `Verify` took `4.2s`)
- **What happens:** Clicking `Reset demo` or `Simulate follow-up logs` takes 2–9 seconds over remote `ap-south-1` Supabase.
- **Exact action:** Wait for the spinner to finish; do not spam-click (buttons disable while in flight). Use the 3–4 seconds to narrate what Postgres is doing.
- **Exact words:** *"While Postgres is evaluating all six detection rules and writing the audit rows to our isolated session, notice the button disables itself so analysts can't accidentally fire duplicate containment."*

### (c) A click does not respond or state looks stuck
- **Exact action:**
  1. Press `Ctrl+R` (hard refresh)—because state is persisted in Postgres per `x-demo-session`, the page recovers at the exact step.
  2. If the tab's session is wedged, open a fresh tab to `http://localhost:3000` (gets a fresh `demo-*` session ID) and click **`Ingest all`** (`~3.7s` to detect & correlate).
- **Exact words:** *"Good news—every state transition is already persisted per session in Postgres, so a quick refresh drops us right back where we left off."*

---

## 6. 10 Likely Panel Questions & Crisp Answers

1. **Why rule-based detection instead of pure ML/LLM?**  
   Determinism and auditability. In a SOC, an analyst needs to know *why* an alert fired (`>= 5` failures in 10 minutes + sensitive file read), mapped directly to MITRE ATT&CK (`T1110`, `T1005`), with zero hallucinated evidence.

2. **Is any of this touching real production logs or real endpoints?**  
   No—100% of the `60` initial events and follow-up batches are synthetic data for `acme-corp`. Containment actions are explicitly simulated, gated by a `SIMULATED` confirmation modal, and only write a synthetic `session_revoked` record to Postgres.

3. **How do you handle false positives so analysts aren't flooded?**  
   Rules are tiered and correlated: `amit.k` triggers low-signal rule `R7` (`40%` confidence, `Low` severity) and stays `Open` with no containment recommended. Only correlated high-confidence chains like `priya.sharma` (`R1`–`R4`, `92%`) enter the approval queue.

4. **How would this scale beyond 60 events?**  
   The schema already partitions every primary key, index, and query by tenant (`org`) and timestamp (`(org, ts)`), with paged `/api/events`. At scale, detection runs incrementally on streaming windows or Postgres triggers/workers rather than scanning all events.

5. **Where does an LLM fit into this architecture?**  
   Look at `generateSummary` in `lib/report.ts`—it already returns a clean `{ headline, body, source }` contract. We intentionally kept it templated and deterministic for reliability, and you can swap the body for an LLM call later without changing the UI or evidence links.

6. **How do you enforce human-in-the-loop so an action can't run twice or skip approval?**  
   Both the UI and server enforce it: actions always start `Pending`, the UI presents a `SIMULATED` AlertDialog, and `/api/actions/[id]/approve` uses an atomic conditional update (`.eq("status", "Pending")`). Concurrent or duplicate approvals return HTTP `409 Conflict`—we tested 5 parallel requests and only 1 succeeded.

7. **Wait—there's no login. Won't two judges clicking at the same time overwrite each other?**  
   Each browser tab generates its own `demo-<short-uuid>` ID in `sessionStorage` and sends it via `x-demo-session`. Postgres isolates every table by `(org, id)` composite keys, so Judge A resetting or approving never touches Judge B's session.

8. **What happens to all those demo sessions in the database?**  
   We added a Postgres cleanup function (`cleanup_old_demo_sessions`) and CLI script (`npm run cleanup-sessions`) that deletes expired `demo-*` sessions older than 24 hours while leaving the immutable `template` rows untouched.

9. **What makes TriageIQ different from standard SIEM/SOAR dashboards?**  
   Most prototypes stop at "Contained." TriageIQ models **post-containment verification (`R6`)** inspired by NIST SP 800-61—catching attacker persistence via a rogue MFA device and forcing escalation from session revocation to account disablement.

10. **What happens if your database credentials fail during the live judging?**  
    Any `503`, `5xx`, or network failure triggers our fallback in `lib/store.ts`, shows a `"Switched to Local mode"` toast, flips the header badge to `Local mode`, and completes the analyst's in-flight action locally in `sessionStorage`.

---

## 7. Second-Screen Cheat Sheet (10 Lines)

- Header check: **`Supabase connected`** + **`SYNTHETIC DATA - SIMULATED RESPONSES`**
- Dashboard: **`Start stream`** (3s) → **`Ingest all`** (`60/60` events, `9` failed logins)
- **`Incidents`**: **`INC-0034`** (`priya.sharma`, `High`, `92%`, `4` alerts) vs **`INC-0018`** (`amit.k`, `Low`, `40%`, `R7`)
- Open **`INC-0034`**: click **`EVT-0046`** pill → `R1`–`R4` (`T1110`, `T1078`, `T1098.005`, `T1005`), `12` events
- **`Approve`** → pause on **`SIMULATED`** dialog → confirm → **`EVT-SR1`** written, status **`Contained`**
- Verify Path 1: **`Persistent attacker`** → **`Simulate follow-up logs`** → **`R6`** (`95%`), **`Reopened` (`Critical`)**, **`ACT-0034-02`**
- Escalate: **`Approve`** stronger action (`Disable account` + `Force password reset`) → **`EVT-SR2`**
- Verify Path 2: **`Clean`** → **`Simulate follow-up logs`** → `0` offending → **`Resolved`**
- Terminal proof: `npm run typecheck && npm run lint && npm test` (`4` files, `15` tests, `1.10s`, mocked DB; live DB verified separately)
- Plan B: If **`Local mode`** appears or `Reset` takes ~9s, narrate the circuit breaker / don't double-click!

---

## Optional Add-On Segments (After the Core 8-Minute Demo-Safe Script)

> Use any subset below **only** when optional services are configured. **If the AI is unavailable:** say *"Our optional AI layer is intentionally offline in the demo-safe profile — watch it degrade silently to deterministic Template mode with zero broken workflow."*

### Add-On A: AI Investigator & Citations (~60s)
- **Click:** Open `/incidents/INC-0034` → click **Run AI investigation**.
- **Point at:** Live SSE step feed, **`Gemini AI`** (or **`Template mode`** + fallback reason code badge when offline), clickable `EVT-*` evidence pills, and *"AI-generated, deterministic severity and confidence are unchanged"*.

### Add-On B: Knowledge Used Drawer (~45s)
- **Click:** Scroll to **Knowledge used** inside the AI Investigator card → click any playbook/ATT&CK card (`PB-001#...`, `ATT-T1110#...`) or **Similar past incidents** card; optionally visit **`/knowledge`**.
- **Point at:** `Keyword-only retrieval` badge if embeddings fall back to BM25, plus official MITRE ATT&CK® link and stable `doc_id#section` citation.

### Add-On C: Session Analyst Memory & Feedback (~45s)
- **Click:** Below the AI report, toggle **Helpful** / **Not helpful**, choose **True positive**, type a short note, click **Save feedback** → click **Memory (N)** in the card header to open the drawer.
- **Point at:** **`Used N analyst note(s)`** pill on re-run, 30-day session-only expiry, delete/clear controls, and guarantee that memory never alters severity, confidence, or allowed actions.

### Add-On D: MCP Server in Claude Desktop (~45s)
- **Show:** `mcp-server/README.md` stdio config snippet (placeholders only, no tokens).
- **Point at:** 8 read-only tools + 1 `propose_response` tool (no approve/reject/execute/delete/reset tool exists), default username masking, and `actor="mcp-client"` audit log entries visible on **`/response`**.

### Add-On E: Evaluation Harness Page (~45s)
- **Click:** Open **`/evals`** in the sidebar.
- **Point at:** Prominent **`FAKE MODE: harness check, not model or retrieval quality`** banner, `30` tuned vs `42` held-out injection cases (`35/42 = 83.33%` scanner, `100%` structural invariants), `42`-query retrieval ablation table, and Phase 4 personalization replay card.
- **Automated verification note:** Backed by **50 Vitest tests**, **28 `agent-service` pytest tests** (27 offline + 1 live skipped), **6 `mcp-server` pytest tests**, **`npm run demo:smoke`**, and **12 Playwright E2E specs** authored under `e2e/` (install Playwright outside offline sandbox to run in Chromium).

