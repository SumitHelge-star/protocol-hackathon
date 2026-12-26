import crypto from "node:crypto"
import { NextResponse, type NextRequest } from "next/server"
import { checkIngestRateLimit } from "@/lib/ingest/rate-limit"
import type { TypedSupabaseClient } from "@/lib/supabase/server"

/** Constant-time string equality check using SHA-256 digests so lengths never leak. */
export function safeTimingEqual(a: string, b: string): boolean {
  const ha = crypto.createHash("sha256").update(a, "utf8").digest()
  const hb = crypto.createHash("sha256").update(b, "utf8").digest()
  return crypto.timingSafeEqual(ha, hb)
}

/**
 * Extracts a safe client IP key from trusted proxy headers (Vercel / reverse proxy).
 * Normalizes and strips unexpected characters so keys remain bounded and injection-safe.
 */
export function extractClientIp(request: NextRequest): string {
  const raw =
    request.headers.get("x-vercel-forwarded-for")?.split(",")[0]?.trim() ||
    request.headers.get("x-real-ip")?.trim() ||
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "unknown"
  const token = raw.split(/[;\s,]/, 1)[0] ?? ""
  const safe = token.replace(/[^a-fA-F0-9:.]/g, "").slice(0, 64)
  return safe || "unknown"
}

/**
 * Enforces opt-in Live mode gating (`LIVE_MODE_ENABLED=true`) and optional shared access code
 * (`LIVE_ACCESS_CODE`, compared via constant-time `safeTimingEqual`).
 */
export function checkLiveGate(request: NextRequest): NextResponse | null {
  if (process.env.LIVE_MODE_ENABLED?.trim().toLowerCase() !== "true") {
    return NextResponse.json(
      { error: "Live mode is disabled on this deployment", liveModeUnavailable: true },
      { status: 503 },
    )
  }
  const requiredCode = process.env.LIVE_ACCESS_CODE?.trim()
  if (requiredCode) {
    const provided = request.headers.get("x-live-access-code")?.trim() ?? ""
    if (!provided || !safeTimingEqual(provided, requiredCode)) {
      return NextResponse.json(
        { error: "Invalid or missing Live mode access code" },
        { status: 401 },
      )
    }
  }
  return null
}

/** Fast in-memory sliding-window pre-check / fallback limiter. */
export function enforceSessionRateLimit(
  bucketKey: string,
  maxRequests: number,
  windowMs = 60_000,
): NextResponse | null {
  const rate = checkIngestRateLimit(bucketKey, maxRequests, windowMs)
  if (!rate.allowed) {
    return NextResponse.json(
      { error: `Rate limit exceeded. Retry in ${rate.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSec) } },
    )
  }
  return null
}

/**
 * Durable DB-backed atomic rate limiter using `public.increment_rate_limit` (migration 009).
 * Fast in-memory pre-check runs first; if the DB RPC fails:
 *   - failMode = "open"  (demo routes): fall back to in-memory decision
 *   - failMode = "closed" (Live/AI routes): return 503 with Retry-After
 */
export async function enforceDurableRateLimit(params: {
  client: TypedSupabaseClient | null
  routeGroup: string
  sessionOrg: string
  request: NextRequest
  maxRequests: number
  windowSeconds?: number
  failMode?: "open" | "closed"
}): Promise<NextResponse | null> {
  const windowSeconds = params.windowSeconds ?? 60
  const failMode = params.failMode ?? "closed"
  const ip = extractClientIp(params.request)
  const key = `${params.routeGroup}:${params.sessionOrg}:${ip}`.slice(0, 200)

  // Fast in-memory pre-check to reject obvious bursts before hitting Postgres
  const fastBlocked = enforceSessionRateLimit(key, params.maxRequests, windowSeconds * 1000)
  if (fastBlocked) return fastBlocked

  if (!params.client || typeof params.client.rpc !== "function") {
    return failMode === "open"
      ? null
      : NextResponse.json(
          { error: "Rate limiter unavailable; retry shortly." },
          { status: 503, headers: { "Retry-After": "10" } },
        )
  }

  try {
    const { data, error } = await params.client.rpc("increment_rate_limit", {
      p_key: key,
      p_window_seconds: windowSeconds,
    })
    if (error) throw error
    const count = typeof data === "number" ? data : Number(data)
    if (Number.isFinite(count) && count > params.maxRequests) {
      return NextResponse.json(
        { error: `Rate limit exceeded. Retry in ${windowSeconds}s.` },
        { status: 429, headers: { "Retry-After": String(windowSeconds) } },
      )
    }
    return null
  } catch {
    if (failMode === "open") return null
    return NextResponse.json(
      { error: "Rate limiter temporarily unavailable; retry shortly." },
      { status: 503, headers: { "Retry-After": "10" } },
    )
  }
}
