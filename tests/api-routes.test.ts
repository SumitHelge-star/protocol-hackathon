import { NextRequest } from "next/server"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { seedTemplateData } from "@/lib/db/demo"
import { InMemorySupabaseMock } from "./helpers/mock-supabase"

let mockInstance: InMemorySupabaseMock | null = null

vi.mock("@/lib/supabase/server", () => ({
  DEFAULT_ORG: "acme-corp",
  getSupabaseServerClient: () => mockInstance?.asClient() ?? null,
}))

import { GET as getEvents } from "@/app/api/events/route"
import { POST as postDetect } from "@/app/api/detect/route"
import { POST as postCorrelate } from "@/app/api/correlate/route"
import { GET as getIncidents } from "@/app/api/incidents/route"
import { GET as getIncidentById } from "@/app/api/incidents/[id]/route"
import { POST as postPropose } from "@/app/api/incidents/[id]/propose/route"
import { GET as getActions } from "@/app/api/actions/route"
import { POST as postApprove } from "@/app/api/actions/[id]/approve/route"
import { POST as postReject } from "@/app/api/actions/[id]/reject/route"
import { POST as postVerify } from "@/app/api/incidents/[id]/verify/route"
import { GET as getAudit } from "@/app/api/audit/route"
import { GET as getStats } from "@/app/api/stats/route"
import { POST as postReset } from "@/app/api/demo/reset/route"

const SESSION_A = "demo-qa-alpha0001"
const SESSION_B = "demo-qa-bravo0002"

function headers(sessionId?: string): HeadersInit {
  return sessionId ? { "x-demo-session": sessionId } : {}
}

describe("API route handlers", () => {
  beforeEach(async () => {
    mockInstance = new InMemorySupabaseMock()
    await seedTemplateData(mockInstance.asClient())
  })

  it("returns localMode fallback when Supabase is unconfigured", async () => {
    mockInstance = null
    const statsRes = await getStats(new NextRequest("http://localhost/api/stats", { headers: headers(SESSION_A) }))
    expect(statsRes.status).toBe(200)
    const statsBody = await statsRes.json()
    expect(statsBody).toMatchObject({ supabaseConnected: false, localMode: true, sessionOrg: SESSION_A })

    const detectRes = await postDetect(
      new NextRequest("http://localhost/api/detect", { method: "POST", headers: headers(SESSION_A) }),
    )
    expect(detectRes.status).toBe(503)
  })

  it("rejects missing or malformed x-demo-session on reset, approve, and reject", async () => {
    const missingReset = await postReset(new NextRequest("http://localhost/api/demo/reset", { method: "POST" }))
    expect(missingReset.status).toBe(400)

    const malformedReset = await postReset(
      new NextRequest("http://localhost/api/demo/reset", { method: "POST", headers: headers("bad") }),
    )
    expect(malformedReset.status).toBe(400)

    const missingApprove = await postApprove(
      new NextRequest("http://localhost/api/actions/ACT-1/approve", { method: "POST" }),
      { params: Promise.resolve({ id: "ACT-1" }) },
    )
    expect(missingApprove.status).toBe(400)

    const malformedReject = await postReject(
      new NextRequest("http://localhost/api/actions/ACT-1/reject", {
        method: "POST",
        headers: headers("not-a-session!"),
      }),
      { params: Promise.resolve({ id: "ACT-1" }) },
    )
    expect(malformedReject.status).toBe(400)

    const badStats = await getStats(new NextRequest("http://localhost/api/stats", { headers: headers("bad") }))
    expect(badStats.status).toBe(400)
  })

  it("runs full API flow with per-session isolation", async () => {
    // Lazy seed Session A on first read
    const evResA = await getEvents(
      new NextRequest("http://localhost/api/events?limit=100", { headers: headers(SESSION_A) }),
    )
    expect(evResA.status).toBe(200)
    expect((await evResA.json()).events).toHaveLength(60)

    await postDetect(new NextRequest("http://localhost/api/detect", { method: "POST", headers: headers(SESSION_A) }))
    const corrResA = await postCorrelate(
      new NextRequest("http://localhost/api/correlate", { method: "POST", headers: headers(SESSION_A) }),
    )
    const corrJsonA = await corrResA.json()
    const priyaA = corrJsonA.incidents.find((i: { user: string }) => i.user === "priya.sharma")
    const actionA = corrJsonA.actions.find((a: { incidentId: string }) => a.incidentId === priyaA.id)

    // Session B starts fresh with 0 incidents despite Session A having correlated incidents
    const listResB = await getIncidents(new NextRequest("http://localhost/api/incidents", { headers: headers(SESSION_B) }))
    expect(listResB.status).toBe(200)
    expect((await listResB.json()).incidents).toHaveLength(0)

    // Detect/correlate in Session B
    await postDetect(new NextRequest("http://localhost/api/detect", { method: "POST", headers: headers(SESSION_B) }))
    await postCorrelate(
      new NextRequest("http://localhost/api/correlate", { method: "POST", headers: headers(SESSION_B) }),
    )

    // Approve in Session A -> Session A becomes Contained while Session B remains Awaiting Approval
    const appResA = await postApprove(
      new NextRequest(`http://localhost/api/actions/${actionA.id}/approve`, {
        method: "POST",
        headers: headers(SESSION_A),
        body: JSON.stringify({ decidedBy: "analyst.oncall" }),
      }),
      { params: Promise.resolve({ id: actionA.id }) },
    )
    expect(appResA.status).toBe(200)

    const detailA = await getIncidentById(
      new NextRequest(`http://localhost/api/incidents/${priyaA.id}`, { headers: headers(SESSION_A) }),
      { params: Promise.resolve({ id: priyaA.id }) },
    )
    expect((await detailA.json()).incident.status).toBe("Contained")

    const detailB = await getIncidentById(
      new NextRequest(`http://localhost/api/incidents/${priyaA.id}`, { headers: headers(SESSION_B) }),
      { params: Promise.resolve({ id: priyaA.id }) },
    )
    expect((await detailB.json()).incident.status).toBe("Awaiting Approval")

    // Re-approving executed action returns 409 Conflict
    const dupApp = await postApprove(
      new NextRequest(`http://localhost/api/actions/${actionA.id}/approve`, {
        method: "POST",
        headers: headers(SESSION_A),
        body: JSON.stringify({ decidedBy: "analyst.oncall" }),
      }),
      { params: Promise.resolve({ id: actionA.id }) },
    )
    expect(dupApp.status).toBe(409)

    // Invalid scenario fails Zod validation (400)
    const badVerify = await postVerify(
      new NextRequest(`http://localhost/api/incidents/${priyaA.id}/verify`, {
        method: "POST",
        headers: headers(SESSION_A),
        body: JSON.stringify({ scenario: "invalid" }),
      }),
      { params: Promise.resolve({ id: priyaA.id }) },
    )
    expect(badVerify.status).toBe(400)

    // Verify persistent -> Reopened
    const verResA = await postVerify(
      new NextRequest(`http://localhost/api/incidents/${priyaA.id}/verify`, {
        method: "POST",
        headers: headers(SESSION_A),
        body: JSON.stringify({ scenario: "persistent" }),
      }),
      { params: Promise.resolve({ id: priyaA.id }) },
    )
    expect(verResA.status).toBe(200)
    const verJsonA = await verResA.json()
    expect(verJsonA.incident.status).toBe("Reopened")
    expect(verJsonA.incident.severity).toBe("Critical")

    const auditResA = await getAudit(new NextRequest("http://localhost/api/audit", { headers: headers(SESSION_A) }))
    expect(auditResA.status).toBe(200)

    const statsResA = await getStats(new NextRequest("http://localhost/api/stats", { headers: headers(SESSION_A) }))
    const statsJsonA = await statsResA.json()
    expect(statsJsonA.supabaseConnected).toBe(true)
    expect(statsJsonA.reopenedCount).toBe(1)

    // Resetting Session A clears Session A only; Session B keeps its incident
    const resetResA = await postReset(
      new NextRequest("http://localhost/api/demo/reset", { method: "POST", headers: headers(SESSION_A) }),
    )
    expect(resetResA.status).toBe(200)

    const afterResetA = await getIncidents(
      new NextRequest("http://localhost/api/incidents", { headers: headers(SESSION_A) }),
    )
    expect((await afterResetA.json()).incidents).toHaveLength(0)

    const afterResetB = await getIncidents(
      new NextRequest("http://localhost/api/incidents", { headers: headers(SESSION_B) }),
    )
    expect((await afterResetB.json()).incidents).toHaveLength(2)

    const missingRes = await getIncidentById(
      new NextRequest("http://localhost/api/incidents/INC-MISSING", { headers: headers(SESSION_A) }),
      { params: Promise.resolve({ id: "INC-MISSING" }) },
    )
    expect(missingRes.status).toBe(404)
  })

  it("returns 400 on malformed JSON bodies and filters GET /api/actions by status", async () => {
    const badEndpoints = [
      postDetect(
        new NextRequest("http://localhost/api/detect", { method: "POST", headers: headers(SESSION_A), body: "{bad" }),
      ),
      postCorrelate(
        new NextRequest("http://localhost/api/correlate", { method: "POST", headers: headers(SESSION_A), body: "{bad" }),
      ),
      postPropose(
        new NextRequest("http://localhost/api/incidents/INC-0034/propose", {
          method: "POST",
          headers: headers(SESSION_A),
          body: "{bad",
        }),
        { params: Promise.resolve({ id: "INC-0034" }) },
      ),
      postVerify(
        new NextRequest("http://localhost/api/incidents/INC-0034/verify", {
          method: "POST",
          headers: headers(SESSION_A),
          body: "{bad",
        }),
        { params: Promise.resolve({ id: "INC-0034" }) },
      ),
      postApprove(
        new NextRequest("http://localhost/api/actions/ACT-1/approve", {
          method: "POST",
          headers: headers(SESSION_A),
          body: "{bad",
        }),
        { params: Promise.resolve({ id: "ACT-1" }) },
      ),
      postReject(
        new NextRequest("http://localhost/api/actions/ACT-1/reject", {
          method: "POST",
          headers: headers(SESSION_A),
          body: "{bad",
        }),
        { params: Promise.resolve({ id: "ACT-1" }) },
      ),
    ]
    for (const res of await Promise.all(badEndpoints)) {
      expect(res.status).toBe(400)
      expect((await res.json()).error).toBe("Invalid JSON body")
    }

    await postDetect(new NextRequest("http://localhost/api/detect", { method: "POST", headers: headers(SESSION_A) }))
    const corr = await (
      await postCorrelate(
        new NextRequest("http://localhost/api/correlate", { method: "POST", headers: headers(SESSION_A) }),
      )
    ).json()
    const act = corr.actions[0]
    await postApprove(
      new NextRequest(`http://localhost/api/actions/${act.id}/approve`, {
        method: "POST",
        headers: headers(SESSION_A),
        body: JSON.stringify({ decidedBy: "analyst.qa" }),
      }),
      { params: Promise.resolve({ id: act.id }) },
    )

    const execRes = await getActions(
      new NextRequest("http://localhost/api/actions?status=Executed", { headers: headers(SESSION_A) }),
    )
    expect(execRes.status).toBe(200)
    const execJson = await execRes.json()
    expect(execJson.actions).toHaveLength(1)
    expect(execJson.actions[0].status).toBe("Executed")

    const pendingRes = await getActions(
      new NextRequest("http://localhost/api/actions?status=Pending", { headers: headers(SESSION_A) }),
    )
    expect(pendingRes.status).toBe(200)
    expect((await pendingRes.json()).actions).toHaveLength(0)

    const invalidStatus = await getActions(
      new NextRequest("http://localhost/api/actions?status=Bogus", { headers: headers(SESSION_A) }),
    )
    expect(invalidStatus.status).toBe(400)
  })

  it("includes localMode: true on 5xx database errors", async () => {
    mockInstance = {
      from: () => {
        throw new Error("Simulated Supabase outage")
      },
    } as unknown as InMemorySupabaseMock

    const evRes = await getEvents(
      new NextRequest("http://localhost/api/events", { headers: headers(SESSION_A) }),
    )
    expect(evRes.status).toBe(500)
    const evJson = await evRes.json()
    expect(evJson.localMode).toBe(true)
  })
})
