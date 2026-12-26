import { NextRequest } from "next/server"
import { describe, expect, it, vi } from "vitest"
import { POST as postCspReport } from "@/app/api/csp-report/route"
import { enforceDurableRateLimit, extractClientIp } from "@/lib/api/security"
import type { TypedSupabaseClient } from "@/lib/supabase/server"

function makeRpcClient(impl: (fn: string, args: Record<string, unknown>) => Promise<{ data: unknown; error: unknown }>): TypedSupabaseClient {
  return { rpc: impl } as unknown as TypedSupabaseClient
}

describe("Durable rate limiting, IP header parsing, and CSP report endpoint", () => {
  it("extracts and sanitizes client IPs safely from trusted proxy headers", () => {
    const r1 = new NextRequest("http://localhost/api/test", {
      headers: { "x-vercel-forwarded-for": "203.0.113.10, 10.0.0.1" },
    })
    expect(extractClientIp(r1)).toBe("203.0.113.10")

    const r2 = new NextRequest("http://localhost/api/test", {
      headers: { "x-real-ip": "198.51.100.7; DROP TABLE rate_limits" },
    })
    expect(extractClientIp(r2)).toBe("198.51.100.7")

    const r3 = new NextRequest("http://localhost/api/test")
    expect(extractClientIp(r3)).toBe("unknown")
  })

  it("handles concurrent increments and window rollover against DB RPC", async () => {
    let dbCount = 0
    const client = makeRpcClient(async (fn) => {
      expect(fn).toBe("increment_rate_limit")
      dbCount += 1
      return { data: dbCount, error: null }
    })

    const req = new NextRequest("http://localhost/api/ai/investigate", {
      headers: { "x-real-ip": "10.0.1.9" },
    })
    const results = await Promise.all([
      enforceDurableRateLimit({ client, routeGroup: "rl-conc", sessionOrg: "demo-rl-1", request: req, maxRequests: 3, windowSeconds: 60, failMode: "closed" }),
      enforceDurableRateLimit({ client, routeGroup: "rl-conc", sessionOrg: "demo-rl-1", request: req, maxRequests: 3, windowSeconds: 60, failMode: "closed" }),
      enforceDurableRateLimit({ client, routeGroup: "rl-conc", sessionOrg: "demo-rl-1", request: req, maxRequests: 3, windowSeconds: 60, failMode: "closed" }),
      enforceDurableRateLimit({ client, routeGroup: "rl-conc", sessionOrg: "demo-rl-1", request: req, maxRequests: 3, windowSeconds: 60, failMode: "closed" }),
    ])
    const blocked = results.filter((r) => r !== null)
    expect(blocked.length).toBe(1)
    expect(blocked[0]?.status).toBe(429)
    expect(blocked[0]?.headers.get("Retry-After")).toBeTruthy()
  })

  it("applies fail-open for demo routes and fail-closed for Live/AI routes on DB failure", async () => {
    const brokenClient = makeRpcClient(async () => ({ data: null, error: new Error("DB down") }))
    const req = new NextRequest("http://localhost/api/test", {
      headers: { "x-real-ip": "10.0.2.5" },
    })

    const demoRes = await enforceDurableRateLimit({
      client: brokenClient,
      routeGroup: "demo-fb",
      sessionOrg: "demo-rl-2",
      request: req,
      maxRequests: 10,
      failMode: "open",
    })
    expect(demoRes).toBeNull()

    const aiRes = await enforceDurableRateLimit({
      client: brokenClient,
      routeGroup: "ai-fb",
      sessionOrg: "demo-rl-3",
      request: req,
      maxRequests: 10,
      failMode: "closed",
    })
    expect(aiRes?.status).toBe(503)
    expect(aiRes?.headers.get("Retry-After")).toBeTruthy()
  })

  it("validates, strips query strings, and caps /api/csp-report", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {})
    const okRes = await postCspReport(
      new NextRequest("http://localhost/api/csp-report", {
        method: "POST",
        headers: { "x-real-ip": "10.9.9.1" },
        body: JSON.stringify({
          "csp-report": {
            "violated-directive": "script-src",
            "blocked-uri": "https://evil.example/script.js?token=SECRET123",
            "document-uri": "https://app.example/incidents?user=alice@example.com",
            disposition: "report",
          },
        }),
      }),
    )
    expect(okRes.status).toBe(204)
    expect(JSON.stringify(warnSpy.mock.calls)).not.toContain("SECRET123")
    expect(JSON.stringify(warnSpy.mock.calls)).not.toContain("alice@example.com")
    warnSpy.mockRestore()

    const bigRes = await postCspReport(
      new NextRequest("http://localhost/api/csp-report", {
        method: "POST",
        headers: { "x-real-ip": "10.9.9.2" },
        body: JSON.stringify({ data: "x".repeat(17_000) }),
      }),
    )
    expect(bigRes.status).toBe(413)

    const badJson = await postCspReport(
      new NextRequest("http://localhost/api/csp-report", {
        method: "POST",
        headers: { "x-real-ip": "10.9.9.3" },
        body: "{not-json",
      }),
    )
    expect(badJson.status).toBe(400)
  })
})
