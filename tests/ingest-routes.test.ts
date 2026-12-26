import crypto from "node:crypto"
import { readFileSync } from "node:fs"
import path from "node:path"
import { NextRequest } from "next/server"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { seedTemplateData } from "@/lib/db/demo"
import { SAMPLE_UPLOAD_CSV } from "@/lib/ingest/upload"
import { InMemorySupabaseMock } from "./helpers/mock-supabase"

let mockInstance: InMemorySupabaseMock | null = null

vi.mock("@/lib/supabase/server", () => ({
  DEFAULT_ORG: "acme-corp",
  getSupabaseServerClient: () => mockInstance?.asClient() ?? null,
}))

import { POST as postApprove } from "@/app/api/actions/[id]/approve/route"
import { POST as postCorrelate } from "@/app/api/correlate/route"
import { POST as postReset } from "@/app/api/demo/reset/route"
import { POST as postDetect } from "@/app/api/detect/route"
import { GET as getIncidents } from "@/app/api/incidents/route"
import { POST as postVerify } from "@/app/api/incidents/[id]/verify/route"
import { POST as postGitHubPoll } from "@/app/api/ingest/github/poll/route"
import { POST as postGitHubWebhook } from "@/app/api/ingest/github/webhook/route"
import { GET as getSources } from "@/app/api/ingest/sources/route"
import { POST as postUpload } from "@/app/api/ingest/upload/route"

const SESSION = "demo-qa-live0001"

function loadFixtureRaw(name: string): string {
  return readFileSync(path.join(process.cwd(), "tests", "fixtures", "github", name), "utf8")
}

describe("Live ingestion API routes", () => {
  const originalEnv = { ...process.env }
  const originalFetch = globalThis.fetch

  beforeEach(async () => {
    mockInstance = new InMemorySupabaseMock()
    await seedTemplateData(mockInstance.asClient())
    process.env.LIVE_MODE_ENABLED = "true"
    delete process.env.LIVE_ACCESS_CODE
    delete process.env.GITHUB_TOKEN
    delete process.env.GITHUB_ALLOWED_REPOS
    delete process.env.GITHUB_WEBHOOK_SECRET
  })

  afterEach(() => {
    process.env = { ...originalEnv }
    globalThis.fetch = originalFetch
  })

  it("returns 503 { liveModeUnavailable: true } when GitHub env vars are missing", async () => {
    const pollRes = await postGitHubPoll(
      new NextRequest("http://localhost/api/ingest/github/poll", {
        method: "POST",
        headers: { "x-demo-session": SESSION },
      }),
    )
    expect(pollRes.status).toBe(503)
    expect(await pollRes.json()).toMatchObject({ liveModeUnavailable: true })

    const hookRes = await postGitHubWebhook(
      new NextRequest("http://localhost/api/ingest/github/webhook", {
        method: "POST",
        body: "{}",
      }),
    )
    expect(hookRes.status).toBe(503)
    expect(await hookRes.json()).toMatchObject({ liveModeUnavailable: true })

    const sourcesRes = await getSources(
      new NextRequest("http://localhost/api/ingest/sources", {
        headers: { "x-demo-session": SESSION },
      }),
    )
    expect(sourcesRes.status).toBe(200)
    expect(await sourcesRes.json()).toMatchObject({ githubConfigured: false, webhookConfigured: false })
  })

  it("handles CSV multipart upload, deduplication, and 400/413 guards", async () => {
    const badReq = await postUpload(
      new NextRequest("http://localhost/api/ingest/upload", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: "{}",
      }),
    )
    expect(badReq.status).toBe(400)

    const bigFile = new File(["x".repeat(5 * 1024 * 1024 + 50)], "huge.csv", { type: "text/csv" })
    const bigForm = new FormData()
    bigForm.append("file", bigFile)
    const tooBig = await postUpload(
      new NextRequest("http://localhost/api/ingest/upload", {
        method: "POST",
        headers: { "x-demo-session": SESSION },
        body: bigForm,
      }),
    )
    expect(tooBig.status).toBe(413)

    const csvFile = new File([SAMPLE_UPLOAD_CSV], "sample.csv", { type: "text/csv" })
    const form = new FormData()
    form.append("file", csvFile)
    const okRes = await postUpload(
      new NextRequest("http://localhost/api/ingest/upload", {
        method: "POST",
        headers: { "x-demo-session": SESSION },
        body: form,
      }),
    )
    expect(okRes.status).toBe(200)
    expect(await okRes.json()).toMatchObject({ accepted: 7, duplicate: 0, rejectedCount: 0 })

    const formDup = new FormData()
    formDup.append("file", new File([SAMPLE_UPLOAD_CSV], "sample.csv", { type: "text/csv" }))
    const dupRes = await postUpload(
      new NextRequest("http://localhost/api/ingest/upload", {
        method: "POST",
        headers: { "x-demo-session": SESSION },
        body: formDup,
      }),
    )
    expect(dupRes.status).toBe(200)
    expect(await dupRes.json()).toMatchObject({ accepted: 0, duplicate: 7 })
  })

  it("polls GitHub read-only, redacts pushed secrets before persistence, and isolates Demo mode", async () => {
    process.env.GITHUB_TOKEN = "test-readonly-token"
    process.env.GITHUB_ALLOWED_REPOS = "acme-sandbox/demo-app"

    const sampleEvents = JSON.parse(loadFixtureRaw("events-api-sample.json")) as unknown[]
    const fakeSecret = ["ghp_", "9876543210abcdef1234567890abcdef1234"].join("")

    globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
      const u = String(url)
      if (u.includes("/events")) {
        return new Response(JSON.stringify(sampleEvents), {
          status: 200,
          headers: { etag: '"etag-1"', "x-poll-interval": "60" },
        })
      }
      if (u.includes("/commits/")) {
        return new Response(
          JSON.stringify({
            files: [{ filename: "secrets.env", patch: `+ GITHUB_PAT=${fakeSecret}` }],
          }),
          { status: 200 },
        )
      }
      return new Response(JSON.stringify({ default_branch: "main" }), { status: 200 })
    }) as typeof fetch

    const pollRes = await postGitHubPoll(
      new NextRequest("http://localhost/api/ingest/github/poll", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ repo: "acme-sandbox/demo-app" }),
      }),
    )
    expect(pollRes.status).toBe(200)
    expect(await pollRes.json()).toMatchObject({ accepted: 8, duplicate: 0 })

    // Verify raw matched secret is NEVER persisted anywhere in database rows
    const storedSerialized = JSON.stringify(mockInstance?.tables)
    expect(storedSerialized).not.toContain(fakeSecret)

    const detectRes = await postDetect(
      new NextRequest("http://localhost/api/detect?mode=live", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ mode: "live" }),
      }),
    )
    expect(detectRes.status).toBe(200)
    const { alerts } = await detectRes.json()
    expect(alerts.some((a: { ruleId: string }) => a.ruleId === "G1")).toBe(true)
    expect(alerts.some((a: { ruleId: string }) => a.ruleId === "G2")).toBe(true)
    expect(alerts.some((a: { ruleId: string }) => a.ruleId === "G4")).toBe(true)

    const corrRes = await postCorrelate(
      new NextRequest("http://localhost/api/correlate?mode=live", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ mode: "live" }),
      }),
    )
    expect(corrRes.status).toBe(200)
    const corrBody = await corrRes.json()
    expect(corrBody.incidents.length).toBeGreaterThanOrEqual(1)
    const mainInc = corrBody.incidents[0]
    expect(mainInc.id).toMatch(/^LIVE-/)

    const act = corrBody.actions.find((a: { incidentId: string }) => a.incidentId === mainInc.id)
    const appRes = await postApprove(
      new NextRequest(`http://localhost/api/actions/${act.id}/approve`, {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ decidedBy: "analyst.oncall" }),
      }),
      { params: Promise.resolve({ id: act.id }) },
    )
    expect(appRes.status).toBe(200)

    const verRes = await postVerify(
      new NextRequest(`http://localhost/api/incidents/${mainInc.id}/verify`, {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ scenario: "persistent" }),
      }),
      { params: Promise.resolve({ id: mainInc.id }) },
    )
    expect(verRes.status).toBe(200)
    expect(await verRes.json()).toMatchObject({
      verificationRun: { outcome: "Reopened" },
      incident: { status: "Reopened", severity: "Critical" },
    })

    // Ensure Demo mode incidents in the same session are still isolated and unaffected
    const demoIncRes = await getIncidents(
      new NextRequest("http://localhost/api/incidents?mode=demo", {
        headers: { "x-demo-session": SESSION },
      }),
    )
    expect(demoIncRes.status).toBe(200)
    expect((await demoIncRes.json()).incidents).toHaveLength(0)

    // Reset Live clears Live rows without clearing Demo seed
    const resetRes = await postReset(
      new NextRequest("http://localhost/api/demo/reset?mode=live", {
        method: "POST",
        headers: { "x-demo-session": SESSION },
      }),
    )
    expect(resetRes.status).toBe(200)
    const liveAfterReset = await getIncidents(
      new NextRequest("http://localhost/api/incidents?mode=live", {
        headers: { "x-demo-session": SESSION },
      }),
    )
    expect((await liveAfterReset.json()).incidents).toHaveLength(0)
  })

  it("verifies webhook HMAC-SHA256, rejects bad signatures (401), and deduplicates deliveries", async () => {
    process.env.GITHUB_WEBHOOK_SECRET = "webhook-hmac-secret"
    process.env.GITHUB_ALLOWED_REPOS = "acme-sandbox/demo-app"

    const rawBody = loadFixtureRaw("webhook-push-forced.json")
    const badRes = await postGitHubWebhook(
      new NextRequest(`http://localhost/api/ingest/github/webhook?session=${SESSION}`, {
        method: "POST",
        headers: {
          "x-github-event": "push",
          "x-github-delivery": "delivery-001",
          "x-hub-signature-256": "sha256=deadbeef",
        },
        body: rawBody,
      }),
    )
    expect(badRes.status).toBe(401)

    const validSig = `sha256=${crypto.createHmac("sha256", "webhook-hmac-secret").update(rawBody, "utf8").digest("hex")}`
    const okRes = await postGitHubWebhook(
      new NextRequest(`http://localhost/api/ingest/github/webhook?session=${SESSION}`, {
        method: "POST",
        headers: {
          "x-github-event": "push",
          "x-github-delivery": "delivery-001",
          "x-hub-signature-256": validSig,
        },
        body: rawBody,
      }),
    )
    expect(okRes.status).toBe(200)
    expect(await okRes.json()).toMatchObject({ ok: true, accepted: 1, duplicate: 0 })

    const dupRes = await postGitHubWebhook(
      new NextRequest(`http://localhost/api/ingest/github/webhook?session=${SESSION}`, {
        method: "POST",
        headers: {
          "x-github-event": "push",
          "x-github-delivery": "delivery-001",
          "x-hub-signature-256": validSig,
        },
        body: rawBody,
      }),
    )
    expect(dupRes.status).toBe(200)
    expect(await dupRes.json()).toMatchObject({ ok: true, accepted: 0, duplicate: 1 })
  })

  it("enforces LIVE_MODE_ENABLED and LIVE_ACCESS_CODE gating cleanly", async () => {
    delete process.env.LIVE_MODE_ENABLED
    const form = new FormData()
    form.append("file", new File([SAMPLE_UPLOAD_CSV], "sample.csv", { type: "text/csv" }))
    const disabledRes = await postUpload(
      new NextRequest("http://localhost/api/ingest/upload", {
        method: "POST",
        headers: { "x-demo-session": SESSION },
        body: form,
      }),
    )
    expect(disabledRes.status).toBe(503)
    expect(await disabledRes.json()).toMatchObject({ liveModeUnavailable: true })

    process.env.LIVE_MODE_ENABLED = "true"
    process.env.LIVE_ACCESS_CODE = "judge-code-123"
    const form2 = new FormData()
    form2.append("file", new File([SAMPLE_UPLOAD_CSV], "sample.csv", { type: "text/csv" }))
    const wrongCodeRes = await postUpload(
      new NextRequest("http://localhost/api/ingest/upload", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "x-live-access-code": "wrong" },
        body: form2,
      }),
    )
    expect(wrongCodeRes.status).toBe(401)
  })
})
