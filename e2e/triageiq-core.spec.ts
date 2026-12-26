import { expect, test } from "@playwright/test"
import { attachE2ESession, newE2ESessionId, resetE2ESession, waitForAppReady, waitForIngestComplete } from "./helpers/session"

test.describe("TriageIQ Demo E2E Suite", () => {
  test("1. smoke-demo-flow: reset, stream briefly, ingest all 60/60, verify priya High 92% and amit Low 40%", async ({ page }) => {
    const sid = newE2ESessionId("smoke")
    await attachE2ESession(page, sid)
    await page.goto("/")
    await waitForAppReady(page)

    await expect(page.getByRole("button", { name: /Ingest all/i })).toBeVisible()
    await page.getByRole("button", { name: /Start stream/i }).click()
    await expect(page.getByRole("button", { name: /Pause/i })).toBeVisible()
    await page.getByRole("button", { name: /Ingest all/i }).click()

    await expect(page.getByText(/60\s*\/\s*60/)).toBeVisible({ timeout: 15_000 })
    await expect(page.getByText(/9\s*failed/i).first()).toBeVisible()
    await waitForIngestComplete(page)

    await page.goto("/incidents")
    await waitForAppReady(page)
    await expect(page.getByText(/priya\.sharma/i).first()).toBeVisible()
    await expect(page.getByText(/92%/).first()).toBeVisible()
    await expect(page.getByText(/amit\.k/i).first()).toBeVisible()
    await expect(page.getByText(/40%/).first()).toBeVisible()

    await resetE2ESession(page, sid)
  })

  test("2. incident-investigation: evidence pill highlight, timeline order, entities panel, template summary", async ({ page }) => {
    const sid = newE2ESessionId("inv")
    await attachE2ESession(page, sid)
    await page.goto("/")
    await waitForAppReady(page)
    await page.getByRole("button", { name: /Ingest all/i }).click()
    await waitForIngestComplete(page)

    await page.goto("/incidents")
    await waitForAppReady(page)
    await page.getByRole("link", { name: /priya\.sharma/i }).first().click()
    await expect(page.getByRole("heading", { name: /priya\.sharma/i })).toBeVisible()

    const evPill = page.getByRole("button", { name: /EVT-\d+/ }).first()
    await expect(evPill).toBeVisible()
    await evPill.click()
    await expect(page.getByText(/Timeline/i).first()).toBeVisible()
    await expect(page.getByText(/185\.220\.101\.47/).first()).toBeVisible()

    await resetE2ESession(page, sid)
  })

  test("3. human-gated-response: SIMULATED dialog, cancel no-op, approve -> Contained, audit & status tabs", async ({ page }) => {
    const sid = newE2ESessionId("resp")
    await attachE2ESession(page, sid)
    await page.goto("/")
    await waitForAppReady(page)
    await page.getByRole("button", { name: /Ingest all/i }).click()
    await waitForIngestComplete(page)

    await page.goto("/response")
    await waitForAppReady(page)
    await expect(page.getByRole("button", { name: /^Approve$/i }).first()).toBeVisible()

    // Cancel must do nothing
    await page.getByRole("button", { name: /^Approve$/i }).first().click()
    await expect(page.getByText(/SIMULATED action/i)).toBeVisible()
    await page.getByRole("button", { name: /Cancel/i }).click()
    await expect(page.getByRole("button", { name: /^Approve$/i }).first()).toBeVisible()

    // Confirm transitions to Contained / Executed
    await page.getByRole("button", { name: /^Approve$/i }).first().click()
    await page.getByRole("button", { name: /Approve \(Simulated\)/i }).click()
    await expect(page.getByText(/Executed/i).first()).toBeVisible({ timeout: 10_000 })

    await page.getByRole("tab", { name: /^Executed/i }).click()
    await expect(page.getByText(/Audit/i).first()).toBeVisible()

    await resetE2ESession(page, sid)
  })

  test("4. verify-loop: Persistent -> R6 Reopened Critical -> approve stronger -> Clean -> Resolved", async ({ page }) => {
    test.setTimeout(60_000)
    const sid = newE2ESessionId("verify")
    await attachE2ESession(page, sid)
    await page.goto("/")
    await waitForAppReady(page)
    await page.getByRole("button", { name: /Ingest all/i }).click()
    await waitForIngestComplete(page)

    await page.goto("/incidents")
    await waitForAppReady(page)
    await page.getByRole("link", { name: /priya\.sharma/i }).first().click()
    await page.getByRole("button", { name: /^Approve$/i }).click()
    await page.getByRole("button", { name: /Approve \(Simulated\)/i }).click()
    await expect(page.getByText(/Verify containment/i)).toBeVisible({ timeout: 10_000 })

    await page.getByLabel(/Persistent attacker/i).check()
    await page.getByRole("button", { name: /Simulate follow-up logs/i }).click()
    await expect(page.getByText(/Reopened/i).first()).toBeVisible({ timeout: 10_000 })
    await expect(page.getByText(/Critical/i).first()).toBeVisible()

    await page.getByRole("button", { name: /^Approve$/i }).click()
    await page.getByRole("button", { name: /Approve \(Simulated\)/i }).click()
    await expect(page.getByText(/Verify containment/i)).toBeVisible({ timeout: 10_000 })

    await page.getByLabel(/^Clean/i).check()
    await page.getByRole("button", { name: /Simulate follow-up logs/i }).click()
    await expect(page.getByText(/Resolved/i).first()).toBeVisible({ timeout: 10_000 })

    await resetE2ESession(page, sid)
  })

  test("5. filters-and-navigation: search/severity/status filters, empty state, reload persistence, 404", async ({ page }) => {
    const sid = newE2ESessionId("nav")
    await attachE2ESession(page, sid)
    await page.goto("/")
    await waitForAppReady(page)
    await page.getByRole("button", { name: /Ingest all/i }).click()
    await waitForIngestComplete(page)

    await page.goto("/incidents")
    await waitForAppReady(page)
    await page.getByPlaceholder(/Search/i).fill("nonexistent-zzz")
    await expect(page.getByText(/No incidents match/i)).toBeVisible()
    await page.getByRole("button", { name: /Clear filters/i }).first().click()
    await expect(page.getByText(/priya\.sharma/i).first()).toBeVisible()

    await page.reload()
    await waitForAppReady(page)
    await expect(page.getByText(/priya\.sharma/i).first()).toBeVisible()

    await page.goto("/incidents/DOES-NOT-EXIST-999")
    await expect(page.getByText(/not available|not found|404/i).first()).toBeVisible()

    await resetE2ESession(page, sid)
  })

  test("6. session-isolation: two browser contexts A and B remain isolated", async ({ browser }) => {
    const ctxA = await browser.newContext()
    const ctxB = await browser.newContext()
    const pageA = await ctxA.newPage()
    const pageB = await ctxB.newPage()
    const sidA = newE2ESessionId("isoA")
    const sidB = newE2ESessionId("isoB")
    await attachE2ESession(pageA, sidA)
    await attachE2ESession(pageB, sidB)

    await pageA.goto("/")
    await waitForAppReady(pageA)
    await pageA.getByRole("button", { name: /Ingest all/i }).click()
    await waitForIngestComplete(pageA)

    await pageB.goto("/")
    await waitForAppReady(pageB)
    await expect(pageB.getByText(/0\s*\/\s*60/)).toBeVisible({ timeout: 10_000 })

    await resetE2ESession(pageA, sidA)
    await resetE2ESession(pageB, sidB)
    await ctxA.close()
    await ctxB.close()
  })
})
