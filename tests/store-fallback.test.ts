import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { shouldFallbackToLocal, useDemo } from "@/lib/store"

describe("store fallback on 503/5xx/network errors", () => {
  const originalFetch = globalThis.fetch

  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
    vi.useRealTimers()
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
  })
})
