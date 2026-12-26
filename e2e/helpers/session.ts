import { expect, type Page } from "@playwright/test"

/**
 * Generates an isolated per-test `demo-e2e-*` session ID and seeds it in `sessionStorage`
 * so parallel Playwright tests never collide with each other or the template org.
 */
export function newE2ESessionId(label = "spec"): string {
  const clean = label.replace(/[^a-zA-Z0-9-]/g, "").slice(0, 12)
  const rand = Math.random().toString(36).slice(2, 10)
  return `demo-e2e-${clean}-${rand}`
}

export async function attachE2ESession(page: Page, sessionId: string): Promise<void> {
  await page.addInitScript((sid) => {
    window.sessionStorage.setItem("triageiq-demo-session", sid)
  }, sessionId)
}

/** Deterministic readiness helper waiting for client hydration, backend mode check, and idle sync. */
export async function waitForAppReady(page: Page): Promise<void> {
  await expect(
    page.locator('main[data-hydrated="true"][data-syncing="false"]:is([data-backend="supabase"], [data-backend="local"])'),
  ).toBeVisible({ timeout: 15_000 })
}

/** Waits until all 60 seed events are shown and any remote detect/correlate sync has settled. */
export async function waitForIngestComplete(page: Page): Promise<void> {
  await expect(page.getByText(/60\s*\/\s*60/)).toBeVisible({ timeout: 15_000 })
  await expect(page.locator('main[data-syncing="false"]')).toBeVisible({ timeout: 15_000 })
}

/**
 * Best-effort cleanup of a single E2E test's own session rows (never touches other sessions).
 */
export async function resetE2ESession(page: Page, sessionId: string): Promise<void> {
  await page.request
    .post("/api/demo/reset", {
      headers: { "x-demo-session": sessionId },
    })
    .catch(() => {})
}
