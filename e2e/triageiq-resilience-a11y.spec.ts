import { expect, test } from "@playwright/test"
import AxeBuilder from "@axe-core/playwright"
import { attachE2ESession, newE2ESessionId, resetE2ESession, waitForAppReady, waitForIngestComplete } from "./helpers/session"

test.describe("TriageIQ Resilience, AI Mock, CSP, Responsive & Accessibility", () => {
  test("7. fallback: simulated 503 switches cleanly to Local mode and completes flow", async ({ page }) => {
    const sid = newE2ESessionId("fb")
    await attachE2ESession(page, sid)
    await page.route("**/api/**", async (route) => {
      if (route.request().url().includes("/api/csp-report")) {
        await route.continue()
        return
      }
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ error: "Simulated outage", localMode: true }),
      })
    })

    await page.goto("/")
    await waitForAppReady(page)
    await expect(page.getByText(/Local mode/i).first()).toBeVisible({ timeout: 10_000 })
    await page.getByRole("button", { name: /Ingest all/i }).click()
    await expect(page.getByText(/60\s*\/\s*60/)).toBeVisible({ timeout: 15_000 })
  })

  test("8. optional-layers-off: Template mode badge with reason code; Live mode toggle hidden", async ({ page }) => {
    const sid = newE2ESessionId("off")
    await attachE2ESession(page, sid)
    await page.goto("/")
    await waitForAppReady(page)
    await expect(page.getByRole("button", { name: /Live mode/i })).toHaveCount(0)

    await page.getByRole("button", { name: /Ingest all/i }).click()
    await waitForIngestComplete(page)
    await page.goto("/incidents")
    await waitForAppReady(page)
    await page.getByRole("link", { name: /priya\.sharma/i }).first().click()
    await page.getByRole("button", { name: /Run AI investigation/i }).click()
    await expect(page.getByText(/Template mode/i)).toBeVisible({ timeout: 15_000 })

    await resetE2ESession(page, sid)
  })

  test("9. ai-panel-mocked: SSE steps, citations, keyword-only badge, feedback, memory drawer, personalization", async ({ page }) => {
    const sid = newE2ESessionId("aimock")
    await attachE2ESession(page, sid)

    const mockIncident = {
      id: "INC-0034",
      title: "Suspected Account Compromise: priya.sharma",
      severity: "High",
      confidence: 92,
      status: "Awaiting Approval",
      user: "priya.sharma",
      ips: ["185.220.101.47"],
      devices: ["pixel-unknown"],
      startedAt: "2026-12-19T09:14:00Z",
      updatedAt: "2026-12-19T09:36:51Z",
      alertIds: ["ALT-R1-01"],
      eventIds: ["EVT-0034", "EVT-0039"],
    }
    const mockAlert = {
      id: "ALT-R1-01",
      ruleId: "R1",
      ruleName: "Brute Force Success",
      severity: "High",
      confidence: 92,
      mitre: { id: "T1110", name: "Brute Force" },
      user: "priya.sharma",
      ip: "185.220.101.47",
      device: "pixel-unknown",
      timestamp: "2026-12-19T09:16:25Z",
      eventIds: ["EVT-0034", "EVT-0039"],
    }
    const mockEvents = [
      {
        id: "EVT-0034",
        timestamp: "2026-12-19T09:14:00Z",
        source: "auth",
        eventType: "login_failed",
        user: "priya.sharma",
        ip: "185.220.101.47",
        country: "RO",
        device: "pixel-unknown",
        status: "failed",
        rawLine: "login_failed priya.sharma 185.220.101.47",
      },
      {
        id: "EVT-0039",
        timestamp: "2026-12-19T09:16:25Z",
        source: "auth",
        eventType: "login_success",
        user: "priya.sharma",
        ip: "185.220.101.47",
        country: "RO",
        device: "pixel-unknown",
        status: "ok",
        rawLine: "login_success priya.sharma 185.220.101.47",
      },
    ]

    await page.route("**/api/stats**", (r) =>
      r.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ supabaseConnected: true, localMode: false, totalEvents: 60 }),
      }),
    )
    await page.route("**/api/events**", (r) =>
      r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ events: mockEvents }) }),
    )
    await page.route("**/api/incidents?*", (r) =>
      r.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ incidents: [mockIncident], alerts: [mockAlert], actions: [] }),
      }),
    )
    await page.route("**/api/incidents/INC-0034", (r) =>
      r.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          incident: mockIncident,
          alerts: [mockAlert],
          findings: [],
          events: mockEvents,
          actions: [],
          audit: [],
          verificationRuns: [],
        }),
      }),
    )
    await page.route("**/api/audit**", (r) =>
      r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ audit: [] }) }),
    )
    await page.route("**/api/memories**", (r) =>
      r.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          memories: [
            {
              id: "MEM-MOCK-1",
              org: sid,
              scope: "user",
              key: "priya.sharma",
              value: "Verified analyst note",
              sourceFeedbackId: null,
              createdAt: "2026-12-20T00:00:00Z",
              expiresAt: "2027-01-20T00:00:00Z",
              active: true,
            },
          ],
        }),
      }),
    )
    await page.route("**/api/ai/investigate?*", (r) =>
      r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ investigation: null }) }),
    )

    await page.route("**/api/ai/investigate/stream", async (route) => {
      const payload = {
        id: "AI-MOCK-1",
        source: "gemini",
        thread_id: `${sid}:INC-0034`,
        status: "awaiting_approval",
        cached: false,
        used_memory_ids: ["MEM-MOCK-1"],
        personalization_reasons: { revoke_session: "approved 4 of 5 similar times" },
        report: {
          headline: "Mocked AI Investigation for priya.sharma",
          narrative: "Brute force EVT-0034 followed by login_success EVT-0039.",
          findings: [
            {
              text: "Correlated Tor brute-force sequence",
              confidence: 92,
              evidence_event_ids: ["EVT-0034", "EVT-0039"],
              mitre_id: "T1110",
            },
          ],
          attack_phases: ["Credential Access"],
          uncertainty_notes: [],
          correlation_notes: [],
        },
        proposed_action: {
          action_type: "revoke_session",
          target: "priya.sharma",
          rationale: "Terminate suspicious token",
          evidence_event_ids: ["EVT-0039"],
          risk_if_wrong: "Forces re-login",
        },
        retrieval_debug: {
          query: "R1 T1110",
          mode: "keyword_only",
          reranker_used: "none",
          fallback_reason: "embedding_error",
          embedding_cache_hit: false,
          latency_ms: 12.3,
          results: [
            {
              doc_id: "PB-001",
              chunk_id: "PB-001#triggers-and-scope",
              title: "Account Compromise Playbook",
              doc_type: "playbook",
              section: "Triggers and Scope",
              snippet: "Correlated R1-R4 alerts indicate account compromise.",
              bm25_score: 4.2,
              vector_score: 0,
              rrf_score: 0.032,
              tags: ["brute-force"],
              mitre_ids: ["T1110"],
            },
          ],
        },
        guardrail_notes: [],
        timings: {},
      }
      const sse = [
        `event: step_started\ndata: ${JSON.stringify({ label: "Investigator: reviewing priya.sharma" })}\n\n`,
        `event: final_result\ndata: ${JSON.stringify(payload)}\n\n`,
      ].join("")
      await route.fulfill({
        status: 200,
        headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        body: sse,
      })
    })

    await page.goto("/incidents/INC-0034")
    await waitForAppReady(page)
    await page.getByRole("button", { name: /Run AI investigation/i }).click()

    await expect(page.getByText(/Mocked AI Investigation for priya\.sharma/i)).toBeVisible({ timeout: 10_000 })
    await expect(page.getByText(/Keyword-only retrieval/i)).toBeVisible()
    await expect(page.getByText(/Used 1 analyst note/i)).toBeVisible()
    await expect(page.getByText(/approved 4 of 5 similar times/i)).toBeVisible()

    await page.getByRole("button", { name: /Memory \(/i }).click()
    await expect(page.getByText(/Session Analyst Memories/i)).toBeVisible()
    await page.keyboard.press("Escape")

    await resetE2ESession(page, sid)
  })

  test("10. console-and-csp: zero console errors, zero CSP violations across all routes", async ({ page }) => {
    const sid = newE2ESessionId("csp")
    await attachE2ESession(page, sid)
    const consoleErrors: string[] = []
    const cspViolations: string[] = []

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text())
    })
    await page.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (e) => {
        console.error(`[CSP_VIOLATION] ${e.effectiveDirective}: ${e.blockedURI}`)
      })
    })
    page.on("console", (msg) => {
      if (msg.text().includes("[CSP_VIOLATION]")) cspViolations.push(msg.text())
    })

    for (const routePath of ["/", "/incidents", "/response", "/sources", "/knowledge", "/evals"]) {
      await page.goto(routePath)
      await expect(page.locator("main")).toBeVisible()
    }

    expect(cspViolations, `CSP violations: ${cspViolations.join("; ")}`).toEqual([])
    expect(consoleErrors, `Console errors: ${consoleErrors.join("; ")}`).toEqual([])
    await resetE2ESession(page, sid)
  })

  test("11. responsive: no horizontal scroll at 1440x900 and 390x844", async ({ page }) => {
    const sid = newE2ESessionId("respv")
    await attachE2ESession(page, sid)
    for (const vp of [
      { width: 1440, height: 900 },
      { width: 390, height: 844 },
    ]) {
      await page.setViewportSize(vp)
      for (const routePath of ["/", "/incidents", "/response", "/knowledge", "/evals"]) {
        await page.goto(routePath)
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth > window.innerWidth + 1,
        )
        expect(overflow, `Horizontal overflow on ${routePath} at ${vp.width}x${vp.height}`).toBe(false)
      }
    }
    await resetE2ESession(page, sid)
  })

  test("12. a11y: zero serious/critical axe-core violations on main routes", async ({ page }) => {
    const sid = newE2ESessionId("a11y")
    await attachE2ESession(page, sid)
    for (const routePath of ["/", "/incidents", "/response", "/knowledge", "/evals"]) {
      await page.goto(routePath)
      const results = await new AxeBuilder({ page }).analyze()
      const bad = results.violations.filter(
        (v) => v.impact === "serious" || v.impact === "critical",
      )
      expect(
        bad.map((v) => `${v.id} (${v.impact}): ${v.help}`),
        `Axe violations on ${routePath}`,
      ).toEqual([])
    }
    await resetE2ESession(page, sid)
  })
})
