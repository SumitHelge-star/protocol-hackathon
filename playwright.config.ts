import { defineConfig, devices } from "@playwright/test"

const PORT = Number(process.env.PLAYWRIGHT_PORT ?? "3000")
const IS_CI = Boolean(process.env.CI)
const USE_DEV = process.env.PLAYWRIGHT_USE_DEV === "1"
const HOST = USE_DEV ? "localhost" : "127.0.0.1"
const BASE_URL = process.env.PLAYWRIGHT_BASE_URL ?? `http://${HOST}:${PORT}`

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: IS_CI,
  retries: IS_CI ? 2 : 0,
  workers: IS_CI ? 2 : undefined,
  reporter: [["html", { open: "never", outputFolder: "playwright-report" }], ["list"]],
  use: {
    baseURL: BASE_URL,
    trace: "on-first-retry",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
  },
  projects: [
    {
      name: "desktop-chromium",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1440, height: 900 },
      },
    },
  ],
  webServer: process.env.PLAYWRIGHT_SKIP_WEBSERVER
    ? undefined
    : {
        command: USE_DEV
          ? `npx next dev -H ${HOST} -p ${PORT}`
          : `npx next start -H ${HOST} -p ${PORT}`,
        url: BASE_URL,
        reuseExistingServer: !IS_CI,
        timeout: 120_000,
        env: {
          CSP_MODE: process.env.CSP_MODE ?? "enforce",
        },
      },
})
