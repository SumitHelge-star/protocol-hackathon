/**
 * End-to-end demo-safe golden-path smoke check.
 * Drives the full TriageIQ state machine in an isolated `demo-smoke-*` session:
 *   reset -> detect -> correlate -> verify priya High 92% & amit Low ->
 *   approve -> verify persistent (Reopened, Critical, stronger action) ->
 *   approve -> verify clean (Resolved) -> verify audit rows -> reset.
 *
 * Usage:
 *   npm run demo:smoke
 *   BASE_URL=https://your-app.vercel.app npm run demo:smoke
 */

const BASE_URL = (process.env.BASE_URL ?? "http://127.0.0.1:3000").replace(/\/+$/, "")
const SESSION = `demo-smoke-${Math.random().toString(36).slice(2, 10)}`
const HEADERS = {
  "x-demo-session": SESSION,
  "Content-Type": "application/json",
}

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) {
    throw new Error(`[demo:smoke FAIL] ${msg}`)
  }
}

async function req<T = Record<string, unknown>>(
  method: string,
  path: string,
  body?: unknown,
): Promise<{ status: number; data: T }> {
  const res = await fetch(`${BASE_URL}${path}`, {
    method,
    headers: HEADERS,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15_000),
  })
  const data = (await res.json().catch(() => ({}))) as T
  return { status: res.status, data }
}

async function main() {
  console.log(`[demo:smoke] Target: ${BASE_URL} | Session: ${SESSION}`)

  const reset1 = await req<{ ok?: boolean }>("POST", "/api/demo/reset")
  assert(reset1.status === 200, `initial reset returned ${reset1.status}`)

  const evRes = await req<{ events?: unknown[] }>("GET", "/api/events?limit=100")
  assert(evRes.status === 200, `GET /api/events returned ${evRes.status}`)
  assert((evRes.data.events?.length ?? 0) === 60, `expected 60 initial events, got ${evRes.data.events?.length}`)

  const det = await req("POST", "/api/detect")
  assert(det.status === 200, `POST /api/detect returned ${det.status}`)

  const cor = await req("POST", "/api/correlate")
  assert(cor.status === 200, `POST /api/correlate returned ${cor.status}`)

  const incRes = await req<{
    incidents?: Array<{ id: string; user: string; severity: string; confidence: number; status: string }>
  }>("GET", "/api/incidents")
  assert(incRes.status === 200, `GET /api/incidents returned ${incRes.status}`)
  const incidents = incRes.data.incidents ?? []
  assert(incidents.length === 2, `expected 2 incidents (priya + amit), got ${incidents.length}`)

  const priya = incidents.find((i) => i.user === "priya.sharma")
  const amit = incidents.find((i) => i.user === "amit.k")
  assert(priya, "priya.sharma incident missing")
  assert(amit, "amit.k incident missing")
  assert(priya.severity === "High" && priya.confidence === 92, `priya expected High/92, got ${priya.severity}/${priya.confidence}`)
  assert(amit.severity === "Low", `amit expected Low, got ${amit.severity}`)

  // Step 1: Approve initial pending action -> Contained
  const actRes = await req<{ actions?: Array<{ id: string; incidentId: string; status: string }> }>(
    "GET",
    "/api/actions?status=Pending",
  )
  const pending1 = actRes.data.actions?.find((a) => a.incidentId === priya.id)
  assert(pending1, "expected pending action for priya.sharma")
  const app1 = await req<{ incident?: { status: string } }>("POST", `/api/actions/${pending1.id}/approve`, {
    decidedBy: "demo-smoke",
  })
  assert(app1.status === 200 && app1.data.incident?.status === "Contained", "first approve must move priya to Contained")

  // Step 2: Verify persistent -> Reopened, Critical, stronger Pending action
  const verP = await req<{ verificationRun?: { outcome: string }; incident?: { status: string; severity: string } }>(
    "POST",
    `/api/incidents/${priya.id}/verify`,
    { scenario: "persistent" },
  )
  assert(
    verP.status === 200 &&
      verP.data.verificationRun?.outcome === "Reopened" &&
      verP.data.incident?.severity === "Critical",
    `persistent verify must reopen incident as Critical (http=${verP.status}, outcome=${verP.data.verificationRun?.outcome}, incidentStatus=${verP.data.incident?.status}, severity=${verP.data.incident?.severity})`,
  )

  // Step 3: Approve stronger action -> Contained
  const actRes2 = await req<{ actions?: Array<{ id: string; incidentId: string; status: string }> }>(
    "GET",
    "/api/actions?status=Pending",
  )
  const pending2 = actRes2.data.actions?.find((a) => a.incidentId === priya.id)
  assert(pending2, "expected escalated pending action after reopen")
  const app2 = await req<{ incident?: { status: string } }>("POST", `/api/actions/${pending2.id}/approve`, {
    decidedBy: "demo-smoke",
  })
  assert(app2.status === 200 && app2.data.incident?.status === "Contained", "second approve must return to Contained")

  // Step 4: Verify clean -> Resolved
  const verC = await req<{ verificationRun?: { outcome: string }; incident?: { status: string; severity: string } }>(
    "POST",
    `/api/incidents/${priya.id}/verify`,
    { scenario: "clean" },
  )
  assert(
    verC.status === 200 && verC.data.verificationRun?.outcome === "Resolved",
    `clean verify must resolve incident (http=${verC.status}, outcome=${verC.data.verificationRun?.outcome}, incidentStatus=${verC.data.incident?.status}, severity=${verC.data.incident?.severity})`,
  )

  // Step 5: Audit log populated & cleanup reset
  const auditRes = await req<{ audit?: unknown[] }>("GET", "/api/audit?limit=100")
  assert((auditRes.data.audit?.length ?? 0) >= 4, "expected audit entries across full lifecycle")

  const reset2 = await req("POST", "/api/demo/reset")
  assert(reset2.status === 200, `cleanup reset returned ${reset2.status}`)

  console.log("[demo:smoke] PASS — full demo-safe lifecycle verified and session reset.")
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err))
  process.exit(1)
})

export {}
