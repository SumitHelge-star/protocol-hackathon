import { mkdirSync } from "node:fs"
import path from "node:path"
import { chromium } from "@playwright/test"

/**
 * Generates README/demo screenshots into docs/screenshots/ against a running server.
 * Usage: npm run e2e:screenshots
 */
const BASE_URL = (process.env.PLAYWRIGHT_BASE_URL ?? "http://127.0.0.1:3000").replace(/\/+$/, "")
const OUT_DIR = path.join(process.cwd(), "docs", "screenshots")

async function main() {
  mkdirSync(OUT_DIR, { recursive: true })
  const browser = await chromium.launch()
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } })
  const page = await context.newPage()
  const sid = `demo-shots-${Math.random().toString(36).slice(2, 10)}`

  await page.addInitScript((s) => window.sessionStorage.setItem("triageiq-demo-session", s), sid)
  await page.goto(`${BASE_URL}/`)
  await page
    .locator('main[data-hydrated="true"][data-syncing="false"]:is([data-backend="supabase"], [data-backend="local"])')
    .waitFor({ timeout: 15_000 })
  await page.getByRole("button", { name: /Ingest all/i }).click()
  await page.getByText(/60\s*\/\s*60/).waitFor({ timeout: 15_000 })
  await page.locator('main[data-syncing="false"]').waitFor({ timeout: 15_000 })
  await page.screenshot({ path: path.join(OUT_DIR, "01-dashboard.png"), fullPage: false })

  await page.goto(`${BASE_URL}/incidents`)
  await page
    .locator('main[data-hydrated="true"][data-syncing="false"]:is([data-backend="supabase"], [data-backend="local"])')
    .waitFor({ timeout: 15_000 })
  await page.getByRole("link", { name: /priya\.sharma/i }).first().click()
  await page.getByRole("heading", { name: /priya\.sharma/i }).waitFor()
  await page.screenshot({ path: path.join(OUT_DIR, "02-incident-evidence.png"), fullPage: false })

  await page.getByRole("button", { name: /Run AI investigation/i }).click()
  await page.getByText(/Template mode/i).waitFor({ timeout: 15_000 })
  await page.screenshot({ path: path.join(OUT_DIR, "03-ai-template-mode.png"), fullPage: false })

  await page.getByRole("button", { name: /^Approve$/i }).click()
  await page.getByRole("alertdialog").getByText(/This is a SIMULATED action/i).waitFor()
  await page.screenshot({ path: path.join(OUT_DIR, "04-approve-dialog.png"), fullPage: false })
  await page.getByRole("button", { name: /Approve \(Simulated\)/i }).click()
  await page.getByText(/Verify containment/i).waitFor({ timeout: 10_000 })

  await page.getByLabel(/Persistent attacker/i).check()
  await page.getByRole("button", { name: /Simulate follow-up logs/i }).click()
  await page.getByText(/Reopened/i).first().waitFor({ timeout: 10_000 })
  await page.screenshot({ path: path.join(OUT_DIR, "05-reopened-critical.png"), fullPage: false })

  await page.getByRole("button", { name: /^Approve$/i }).click()
  await page.getByRole("alertdialog").getByText(/This is a SIMULATED action/i).waitFor()
  await page.getByRole("button", { name: /Approve \(Simulated\)/i }).click()
  await page.getByText(/Verify containment/i).waitFor({ timeout: 10_000 })
  await page.getByLabel(/^Clean/i).check()
  await page.getByRole("button", { name: /Simulate follow-up logs/i }).click()
  await page.getByText(/Resolved/i).first().waitFor({ timeout: 10_000 })
  await page.screenshot({ path: path.join(OUT_DIR, "06-resolved.png"), fullPage: false })

  await page.request.post(`${BASE_URL}/api/demo/reset`, { headers: { "x-demo-session": sid } }).catch(() => {})
  await browser.close()
  console.log(`[e2e:screenshots] Saved 6 screenshots to ${OUT_DIR}`)
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
