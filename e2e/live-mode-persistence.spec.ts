import { expect, test, type Page } from "@playwright/test"
import { attachE2ESession, newE2ESessionId, waitForAppReady } from "./helpers/session"

const LIVE_INCIDENT_ID = "LIVE-INC-UP-0001"
const RAW_USER = "maya.lin"
const RAW_EMAIL = "maya.lin@example.org"
const ATTACKER_IP = "198.51.100.77"

function buildLiveFixture() {
  const incident = {
    id: LIVE_INCIDENT_ID,
    title: `Suspected Account Compromise: ${RAW_USER}`,
    severity: "High",
    confidence: 90,
    status: "Awaiting Approval",
    user: RAW_USER,
    ips: [ATTACKER_IP],
    devices: [`${RAW_USER}-laptop`],
    startedAt: "2026-12-26T08:00:00Z",
    updatedAt: "2026-12-26T08:05:00Z",
    alertIds: ["LIVE-ALR-R1-0001"],
    eventIds: ["LIVE-EVT-0001", "LIVE-EVT-0002"],
  }
  const alert = {
    id: "LIVE-ALR-R1-0001",
    ruleId: "R1",
    ruleName: "Brute Force Success",
    severity: "High",
    confidence: 90,
    mitre: { id: "T1110", name: "Brute Force" },
    user: RAW_USER,
    ip: ATTACKER_IP,
    device: `${RAW_USER}-laptop`,
    timestamp: "2026-12-26T08:05:00Z",
    eventIds: ["LIVE-EVT-0001", "LIVE-EVT-0002"],
  }
  const events = [
    {
      id: "LIVE-EVT-0001",
      timestamp: "2026-12-26T08:00:00Z",
      source: "auth",
      sourceKind: "upload",
      eventType: "login_failed",
      user: RAW_USER,
      ip: ATTACKER_IP,
      country: "Romania",
      device: `${RAW_USER}-laptop`,
      resource: `/users/${RAW_USER}/payroll_q4.csv`,
      status: "failed",
      rawLine: `ts=2026-12-26T08:00:00Z user=${RAW_USER} email=${RAW_EMAIL} ip=${ATTACKER_IP} status=failed`,
    },
    {
      id: "LIVE-EVT-0002",
      timestamp: "2026-12-26T08:05:00Z",
      source: "auth",
      sourceKind: "upload",
      eventType: "login_success",
      user: RAW_USER,
      ip: ATTACKER_IP,
      country: "Romania",
      device: `${RAW_USER}-laptop`,
      status: "success",
      rawLine: `ts=2026-12-26T08:05:00Z user=${RAW_USER} email=${RAW_EMAIL} ip=${ATTACKER_IP} status=success`,
    },
  ]
  const action = {
    id: "ACT-LIVE-001",
    incidentId: LIVE_INCIDENT_ID,
    type: "revoke_session",
    steps: ["revoke_session", "block_ip"],
    title: `Revoke active sessions for ${RAW_USER} and block IP ${ATTACKER_IP}`,
    reasoning: `The credential for ${RAW_USER} was brute-forced from ${ATTACKER_IP}.`,
    status: "Pending",
    decidedBy: null,
    decidedAt: null,
    createdAt: "2026-12-26T08:05:00Z",
  }
  return { incident, alert, events, action }
}

async function mockLiveApiRoutes(page: Page, seenModeQueries: string[]) {
  const { incident, alert, events, action } = buildLiveFixture()

  await page.route("**/api/stats**", async (route) => {
    const url = new URL(route.request().url())
    seenModeQueries.push(url.searchParams.get("mode") ?? "none")
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ supabaseConnected: true, localMode: false, totalEvents: events.length }),
    })
  })
  await page.route("**/api/events**", async (route) => {
    const url = new URL(route.request().url())
    const isLive = url.searchParams.get("mode") === "live"
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ events: isLive ? events : [] }),
    })
  })
  await page.route("**/api/incidents?*", async (route) => {
    const url = new URL(route.request().url())
    const isLive = url.searchParams.get("mode") === "live"
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        incidents: isLive ? [incident] : [],
        alerts: isLive ? [alert] : [],
        actions: isLive ? [action] : [],
      }),
    })
  })
  await page.route(`**/api/incidents/${LIVE_INCIDENT_ID}`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        incident,
        alerts: [alert],
        findings: [
          {
            findingId: "F-LIVE-R1-0001",
            title: "Brute Force Success",
            description: `1 failed login for ${RAW_USER} from ${ATTACKER_IP} (Romania) at 08:00:00 UTC, followed by a successful login at 08:05:00 UTC from the same IP.`,
            logEventIds: ["LIVE-EVT-0001", "LIVE-EVT-0002"],
            severity: "High",
            confidence: 90,
            ruleId: "R1",
          },
        ],
        events,
        actions: [action],
        audit: [],
        verificationRuns: [],
      }),
    })
  })
  await page.route("**/api/audit**", (r) =>
    r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ audit: [] }) }),
  )
  await page.route("**/api/memories**", (r) =>
    r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ memories: [] }) }),
  )
  await page.route("**/api/preferences**", (r) =>
    r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ reasons: {} }) }),
  )
  await page.route("**/api/ai/investigate?*", (r) =>
    r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ investigation: null }) }),
  )
}

test.describe("Live Mode persistence and privacy on refresh", () => {
  test("preserves Live Mode and PII masking across page refresh on LIVE-INC-UP incident", async ({ page }) => {
    const sid = newE2ESessionId("livepersist")
    const seenModes: string[] = []
    await attachE2ESession(page, sid)
    await mockLiveApiRoutes(page, seenModes)

    // Seed persisted Live Mode session state as it exists before reload
    await page.addInitScript(() => {
      if (!window.sessionStorage.getItem("triageiq-demo")) {
        window.sessionStorage.setItem(
          "triageiq-demo",
          JSON.stringify({
            state: {
              appMode: "live",
              maskPii: true,
              maskPiiByMode: { demo: false, live: true },
              lastBackendMode: "supabase",
              streamedCount: 0,
              streaming: false,
              speed: 1,
              extraEvents: [],
              liveLocalEvents: [],
              containments: [],
              incidentStatus: {},
              revocationEvents: {},
              actions: [],
              audit: [],
              verifyResults: [],
              scenario: "clean",
              followUpRuns: 0,
              clock: "2026-12-26T08:00:00Z",
              counter: 0,
              selectedEventId: null,
            },
            version: 2,
          }),
        )
      }
    })

    await page.goto(`/incidents/${LIVE_INCIDENT_ID}`)
    await waitForAppReady(page)
    await expect(page.locator("main")).toHaveAttribute("data-mode", "live")
    await expect(page.locator("main")).toHaveAttribute("data-mask-pii", "true")
    await expect(page.getByText(/LIVE DATA - READ-ONLY/i)).toBeVisible()
    await expect(page.locator("main")).not.toContainText(RAW_USER)
    await expect(page.locator("main")).not.toContainText(RAW_EMAIL)

    seenModes.length = 0
    await page.reload()
    await waitForAppReady(page)

    // Refresh must stay in Live Mode, keep masking enabled, and never fire premature mode=demo stats fetches
    await expect(page.locator("main")).toHaveAttribute("data-mode", "live")
    await expect(page.locator("main")).toHaveAttribute("data-mask-pii", "true")
    await expect(page.getByText(/LIVE DATA - READ-ONLY/i)).toBeVisible()
    await expect(page.locator("main")).not.toContainText(RAW_USER)
    await expect(page.locator("main")).not.toContainText(RAW_EMAIL)
    expect(seenModes).not.toContain("demo")
  })

  test("masks live incident data on direct navigation in a fresh tab with Demo/mismatch mode", async ({ page }) => {
    const sid = newE2ESessionId("livedirect")
    const seenModes: string[] = []
    await attachE2ESession(page, sid)
    await mockLiveApiRoutes(page, seenModes)

    await page.goto(`/incidents/${LIVE_INCIDENT_ID}`)
    await waitForAppReady(page)

    // Regardless of whether LIVE_MODE_ENABLED is true or false on the server, raw PII must NEVER appear
    await expect(page.getByRole("heading", { name: /Suspected Account Compromise/i })).toBeVisible()
    await expect(page.locator("main")).not.toContainText(RAW_USER)
    await expect(page.locator("main")).not.toContainText(RAW_EMAIL)
  })

  test("preserves explicit masking preference across refresh while isolating Demo tabs", async ({ browser }) => {
    const liveContext = await browser.newContext()
    const demoContext = await browser.newContext()
    try {
      const livePage = await liveContext.newPage()
      const demoPage = await demoContext.newPage()
      await attachE2ESession(livePage, newE2ESessionId("livemaskpref"))
      await attachE2ESession(demoPage, newE2ESessionId("demotab"))
      await mockLiveApiRoutes(livePage, [])

      await livePage.addInitScript(() => {
        if (!window.sessionStorage.getItem("triageiq-demo")) {
          window.sessionStorage.setItem(
            "triageiq-demo",
            JSON.stringify({
              state: {
                appMode: "live",
                maskPii: false,
                maskPiiByMode: { demo: false, live: false },
                lastBackendMode: "supabase",
                streamedCount: 0,
                streaming: false,
                speed: 1,
                extraEvents: [],
                liveLocalEvents: [],
                containments: [],
                incidentStatus: {},
                revocationEvents: {},
                actions: [],
                audit: [],
                verifyResults: [],
                scenario: "clean",
                followUpRuns: 0,
                clock: "2026-12-26T08:00:00Z",
                counter: 0,
                selectedEventId: null,
              },
              version: 2,
            }),
          )
        }
      })

      await livePage.goto(`/incidents/${LIVE_INCIDENT_ID}`)
      await waitForAppReady(livePage)
      await expect(livePage.locator("main")).toHaveAttribute("data-mode", "live")
      await expect(livePage.locator("main")).toHaveAttribute("data-mask-pii", "false")
      await expect(livePage.locator("main")).toContainText(RAW_USER)

      await livePage.reload()
      await waitForAppReady(livePage)
      await expect(livePage.locator("main")).toHaveAttribute("data-mode", "live")
      await expect(livePage.locator("main")).toHaveAttribute("data-mask-pii", "false")
      await expect(livePage.locator("main")).toContainText(RAW_USER)

      // Separate Demo context must remain unaffected in Demo mode
      await demoPage.goto("/")
      await waitForAppReady(demoPage)
      await expect(demoPage.locator("main")).toHaveAttribute("data-mode", "demo")
      await expect(demoPage.getByText(/SYNTHETIC DATA - SIMULATED RESPONSES/i)).toBeVisible()
    } finally {
      await liveContext.close()
      await demoContext.close()
    }
  })
})
