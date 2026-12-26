# Playwright E2E Suite (`e2e/`)

Covers 12 Chromium specs (core demo flow, evidence investigation, human-gated response, verify/reopen loop, filters & 404, session isolation, Local mode fallback, optional layers off, mocked AI panel, zero console/CSP violations under `CSP_MODE=enforce`, responsive `1440×900` / `390×844`, and axe-core accessibility).

> **Note:** `@playwright/test` and `@axe-core/playwright` are intentionally kept in separate setup instructions below when offline/sandboxed.

## Install & Run

**Bash:**
```bash
npm install -D @playwright/test @axe-core/playwright
npx playwright install chromium
CSP_MODE=enforce npm run build && CSP_MODE=enforce npm run e2e
npm run e2e:report
npm run e2e:screenshots
```

**Windows PowerShell:**
```powershell
npm install -D @playwright/test @axe-core/playwright
npx playwright install chromium
$env:CSP_MODE="enforce"; npm run build; npm run e2e
npm run e2e:report
npm run e2e:screenshots
```

To regenerate visual baselines in `docs/screenshots/`, ensure the dev/prod server is running and run `npm run e2e:screenshots`.
