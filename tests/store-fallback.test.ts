import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { mergePersistedDemoState, resolveEffectiveMaskPii, shouldFallbackToLocal, useDemo } from "@/lib/store"

describe("store fallback on 503/5xx/network errors", () => {
  const originalFetch = globalThis.fetch

  beforeEach(() => {
    vi.useFakeTimers()
    useDemo.setState({ backendMode: "local", fallbackNotice: null, actionError: null, busyActionId: null, busyIncidentId: null })
    useDemo.getState().reset()
  })

  afterEach(() => {
    useDemo.setState({ appMode: "demo" })
    globalThis.fetch = originalFetch
    vi.useRealTimers()
  })

  it.each([0, 1])("reports live scan counts after correlation with %i alerts", async (n) => {
    useDemo.setState({ backendMode: "supabase", appMode: "live" })
    const request = vi.fn()
      .mockResolvedValueOnce(Response.json({ totalEvents: 5, alerts: Array(n).fill({}) }))
      .mockResolvedValueOnce(Response.json({ incidents: [] }))
    globalThis.fetch = request
    const result = useDemo.getState().detectLive()
    expect(useDemo.getState().syncingRemote).toBe(true)
    expect(await result).toEqual({ events: 5, alerts: n })
    expect(request.mock.calls.map(([url]) => url)).toEqual(["/api/detect?mode=live", "/api/correlate?mode=live"])
    expect(useDemo.getState().syncingRemote).toBe(false)
  })

  it("does not report success when live correlation fails", async () => {
    useDemo.setState({ backendMode: "supabase", appMode: "live" })
    globalThis.fetch = vi.fn()
      .mockResolvedValueOnce(Response.json({ totalEvents: 5, alerts: [] }))
      .mockResolvedValueOnce(Response.json({ error: "Failed" }, { status: 400 }))
    expect(await useDemo.getState().detectLive()).toBeNull()
    expect(useDemo.getState().syncingRemote).toBe(false)
  })

  it("classifies 503, 5xx, and network errors as fallback-eligible, but never 400/404/409", () => {
    expect(shouldFallbackToLocal(new TypeError("fetch failed"))).toBe(true)
    expect(shouldFallbackToLocal(Object.assign(new Error("down"), { status: 503 }))).toBe(true)
    expect(shouldFallbackToLocal(Object.assign(new Error("db error"), { status: 500 }))).toBe(true)
    expect(shouldFallbackToLocal(Object.assign(new Error("bad gateway"), { status: 502 }))).toBe(true)

    expect(shouldFallbackToLocal(Object.assign(new Error("bad input"), { status: 400 }))).toBe(false)
    expect(shouldFallbackToLocal(Object.assign(new Error("missing"), { status: 404 }))).toBe(false)
    expect(shouldFallbackToLocal(Object.assign(new Error("conflict"), { status: 409 }))).toBe(false)
  })

  it("completes in-flight approve locally and emits Switched to Local mode toast on 500 error", async () => {
    useDemo.getState().reset()
    useDemo.setState({ backendMode: "local", fallbackNotice: null })
    useDemo.getState().ingestAll()

    const initialState = useDemo.getState()
    const pending = initialState.actions.find((a) => a.status === "Pending")!
    expect(pending).toBeDefined()

    // Simulate store synced with Supabase right before Supabase fails with 500
    useDemo.getState().syncFromRemote({
      events: initialState.events,
      alerts: initialState.alerts,
      incidents: initialState.incidents,
      actions: initialState.actions,
      audit: initialState.audit,
    })
    useDemo.setState({ backendMode: "supabase", fallbackNotice: null, actionError: null })

    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: "Supabase unreachable", localMode: true }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      }),
    )

    useDemo.getState().approve(pending.id)
    await vi.runAllTimersAsync()

    const after = useDemo.getState()
    expect(after.backendMode).toBe("local")
    expect(after.fallbackNotice).toBe("Switched to Local mode")
    expect(after.actions.find((a) => a.id === pending.id)?.status).toBe("Executed")
    expect(after.incidents.find((i) => i.id === pending.incidentId)?.status).toBe("Contained")
  })

  it("does NOT fall back to Local mode on 409 conflict", async () => {
    useDemo.getState().reset()
    useDemo.setState({ backendMode: "local", fallbackNotice: null })
    useDemo.getState().ingestAll()

    const initialState = useDemo.getState()
    const pending = initialState.actions.find((a) => a.status === "Pending")!
    useDemo.getState().syncFromRemote({
      events: initialState.events,
      alerts: initialState.alerts,
      incidents: initialState.incidents,
      actions: initialState.actions,
      audit: initialState.audit,
    })
    useDemo.setState({ backendMode: "supabase", fallbackNotice: null, actionError: null })

    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: "Conflict", localMode: false }), {
        status: 409,
        headers: { "Content-Type": "application/json" },
      }),
    )

    useDemo.getState().approve(pending.id)
    await vi.advanceTimersByTimeAsync(100)

    const after = useDemo.getState()
    expect(after.backendMode).toBe("supabase")
    expect(after.fallbackNotice).toBeNull()
    expect(after.actionError).toBe("Conflict")
    expect(after.actions.find((a) => a.id === pending.id)?.status).toBe("Pending")
  })

  it("applies server approve payload immediately in Supabase mode (no stale Pending)", async () => {
    useDemo.getState().reset()
    useDemo.setState({ backendMode: "local", fallbackNotice: null })
    useDemo.getState().ingestAll()

    const base = useDemo.getState()
    const baseInc = base.incidents.find((i) => i.user === "priya.sharma")!
    const remoteAction = {
      ...base.actions.find((a) => a.incidentId === baseInc.id)!,
      id: "ACT-0034-01",
      status: "Pending" as const,
    }
    useDemo.getState().syncFromRemote({
      events: base.events,
      alerts: base.alerts,
      incidents: [baseInc],
      actions: [remoteAction],
      audit: base.audit,
    })
    useDemo.setState({ backendMode: "supabase", actionError: null })

    const executedAction = { ...remoteAction, status: "Executed" as const, decidedBy: "analyst.oncall" }
    const containedIncident = { ...baseInc, status: "Contained" as const }
    const revocationEvent = {
      id: "EVT-SR1",
      timestamp: "2026-12-19T09:40:00Z",
      source: "auth" as const,
      sourceKind: "synthetic" as const,
      eventType: "session_revoked" as const,
      user: "priya.sharma",
      ip: "10.0.0.1",
      country: "IN",
      device: "soar-engine",
      status: "ok",
      rawLine: "session_revoked priya.sharma",
    }

    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ action: executedAction, incident: containedIncident, revocationEvent }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    )

    useDemo.getState().approve(remoteAction.id)
    await vi.advanceTimersByTimeAsync(50)

    const after = useDemo.getState()
    expect(after.actions.find((a) => a.id === "ACT-0034-01")?.status).toBe("Executed")
    expect(after.incidents.find((i) => i.id === baseInc.id)?.status).toBe("Contained")
    expect(after.eventById["EVT-SR1"]?.eventType).toBe("session_revoked")
    expect(after.actionError).toBeNull()
  })

  it("reverts optimistic Approved status and surfaces actionError on 404 without falling back", async () => {
    useDemo.getState().reset()
    useDemo.setState({ backendMode: "local", fallbackNotice: null })
    useDemo.getState().ingestAll()

    const base = useDemo.getState()
    const pending = base.actions.find((a) => a.status === "Pending")!
    useDemo.getState().syncFromRemote({
      events: base.events,
      alerts: base.alerts,
      incidents: base.incidents,
      actions: [pending],
      audit: base.audit,
    })
    useDemo.setState({ backendMode: "supabase", fallbackNotice: null, actionError: null })

    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: `Action ${pending.id} not found`, localMode: false }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      }),
    )

    useDemo.getState().approve(pending.id)
    await vi.advanceTimersByTimeAsync(50)

    const after = useDemo.getState()
    expect(after.backendMode).toBe("supabase")
    expect(after.actionError).toBe(`Action ${pending.id} not found`)
    expect(after.actions.find((a) => a.id === pending.id)?.status).toBe("Pending")
  })

  it("applies server verify payload for Persistent -> Reopened (Critical) and Clean -> Resolved", async () => {
    useDemo.getState().ingestAll()

    const base = useDemo.getState()
    const baseInc = { ...base.incidents.find((i) => i.user === "priya.sharma")!, status: "Contained" as const }
    useDemo.getState().syncFromRemote({
      events: base.events,
      alerts: base.alerts,
      incidents: [baseInc],
      actions: [],
      audit: base.audit,
    })
    useDemo.setState({ backendMode: "supabase", scenario: "persistent", actionError: null })

    const reopenedInc = { ...baseInc, status: "Reopened" as const, severity: "Critical" as const }
    const strongerAction = {
      id: "ACT-0034-02",
      incidentId: baseInc.id,
      type: "disable_account" as const,
      steps: ["disable_account" as const, "force_password_reset" as const],
      title: "Disable account and force password reset",
      reasoning: "R6 persistence detected",
      status: "Pending" as const,
      decidedBy: null,
      decidedAt: null,
      createdAt: "2026-12-19T09:45:00Z",
    }

    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          verificationRun: {
            incidentId: baseInc.id,
            scenario: "persistent",
            outcome: "Reopened",
            eventIds: ["EVT-F101"],
            offendingEventIds: ["EVT-F101"],
            at: "2026-12-19T09:45:00Z",
          },
          incident: reopenedInc,
          alerts: base.alerts,
          newAction: strongerAction,
          events: [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    )

    useDemo.getState().simulateFollowUp(baseInc.id)
    await vi.advanceTimersByTimeAsync(50)

    let after = useDemo.getState()
    expect(after.incidents.find((i) => i.id === baseInc.id)?.status).toBe("Reopened")
    expect(after.incidents.find((i) => i.id === baseInc.id)?.severity).toBe("Critical")
    expect(after.actions.find((a) => a.id === "ACT-0034-02")?.status).toBe("Pending")

    useDemo.setState({ scenario: "clean" })
    const resolvedInc = { ...reopenedInc, status: "Resolved" as const }
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          verificationRun: {
            incidentId: baseInc.id,
            scenario: "clean",
            outcome: "Resolved",
            eventIds: ["EVT-F201"],
            offendingEventIds: [],
            at: "2026-12-19T09:55:00Z",
          },
          incident: resolvedInc,
          alerts: base.alerts,
          newAction: null,
          events: [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    )

    useDemo.getState().simulateFollowUp(baseInc.id)
    await vi.advanceTimersByTimeAsync(50)

    after = useDemo.getState()
    expect(after.incidents.find((i) => i.id === baseInc.id)?.status).toBe("Resolved")
  })

  it("defers local derivation on rehydrate merge when lastBackendMode was supabase, and recovers on local fallback", () => {
    const current = useDemo.getState()
    const merged = mergePersistedDemoState(
      { streamedCount: 60, lastBackendMode: "supabase" },
      current,
    )
    expect(merged.lastBackendMode).toBe("supabase")
    expect(merged.incidents).toHaveLength(0)
    expect(merged.actions).toHaveLength(0)
    expect(merged.events).toHaveLength(0)

    useDemo.setState({ ...merged, backendMode: "checking" })
    useDemo.getState().setBackendMode("local", { notify: false })
    const recovered = useDemo.getState()
    expect(recovered.backendMode).toBe("local")
    expect(recovered.incidents.length).toBeGreaterThanOrEqual(2)
    expect(recovered.actions.length).toBeGreaterThanOrEqual(1)
  })

  it("enforces live PII masking during hydration and mode mismatch while preserving workspace prefs", () => {
    // Live entities are always masked while hydrating or when workspace mode is not "live"
    expect(
      resolveEffectiveMaskPii(
        { appMode: "live", maskPii: false, hydrated: false, maskPiiByMode: { demo: false, live: false } },
        true,
      ),
    ).toBe(true)
    expect(
      resolveEffectiveMaskPii(
        { appMode: "demo", maskPii: false, hydrated: true, maskPiiByMode: { demo: false, live: false } },
        true,
      ),
    ).toBe(true)
    // Once hydrated in Live mode, respects explicit preference
    expect(
      resolveEffectiveMaskPii(
        { appMode: "live", maskPii: false, hydrated: true, maskPiiByMode: { demo: false, live: false } },
        true,
      ),
    ).toBe(false)
    expect(
      resolveEffectiveMaskPii(
        { appMode: "live", maskPii: true, hydrated: true, maskPiiByMode: { demo: false, live: true } },
        true,
      ),
    ).toBe(true)
    // Demo entities follow demo maskPii directly
    expect(
      resolveEffectiveMaskPii(
        { appMode: "demo", maskPii: false, hydrated: true, maskPiiByMode: { demo: false, live: true } },
        false,
      ),
    ).toBe(false)

    // Restores appMode: "live" and defaults live masking to true across legacy persisted shapes
    const current = useDemo.getState()
    const mergedLive = mergePersistedDemoState(
      { appMode: "live", lastBackendMode: "supabase" },
      current,
    )
    expect(mergedLive.appMode).toBe("live")
    expect(mergedLive.maskPii).toBe(true)
    expect(mergedLive.maskPiiByMode).toEqual({ demo: false, live: true })

    // Preserves explicit per-mode masking preferences when switching modes
    useDemo.setState({
      ...mergedLive,
      backendMode: "local",
      hydrated: true,
    })
    useDemo.getState().setMaskPii(false)
    expect(useDemo.getState().maskPiiByMode.live).toBe(false)

    useDemo.getState().setAppMode("demo")
    expect(useDemo.getState().appMode).toBe("demo")
    expect(useDemo.getState().maskPii).toBe(false)

    useDemo.getState().setAppMode("live")
    expect(useDemo.getState().appMode).toBe("live")
    expect(useDemo.getState().maskPii).toBe(false)
  })
})
