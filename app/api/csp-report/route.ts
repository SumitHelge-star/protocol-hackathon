import { NextRequest, NextResponse } from "next/server"
import { checkIngestRateLimit } from "@/lib/ingest/rate-limit"

const MAX_REPORT_BYTES = 16_384

function sanitizeDirective(val: unknown): string {
  return typeof val === "string" ? val.replace(/[\r\n\t]/g, " ").slice(0, 80) : "unknown"
}

function sanitizeOriginPath(val: unknown): string {
  if (typeof val !== "string") return ""
  try {
    const u = new URL(val)
    // Strip query string / fragment to avoid logging PII or tokens
    return `${u.origin}${u.pathname}`.slice(0, 160)
  } catch {
    return val.split(/[?#]/, 1)[0].slice(0, 160)
  }
}

export async function POST(request: NextRequest) {
  const ip =
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    request.headers.get("x-real-ip")?.trim() ||
    "local"
  const rate = checkIngestRateLimit(`csp:${ip}`, 60, 60_000)
  if (!rate.allowed) {
    return new NextResponse(null, {
      status: 429,
      headers: { "Retry-After": String(rate.retryAfterSec) },
    })
  }

  const len = Number(request.headers.get("content-length") ?? "0")
  if (len > MAX_REPORT_BYTES) {
    return NextResponse.json({ error: "CSP report too large" }, { status: 413 })
  }

  const raw = await request.text()
  if (raw.length > MAX_REPORT_BYTES) {
    return NextResponse.json({ error: "CSP report too large" }, { status: 413 })
  }

  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>
    const report = (parsed["csp-report"] ?? parsed) as Record<string, unknown>
    console.warn("[csp-report]", {
      directive: sanitizeDirective(report["violated-directive"] ?? report["effective-directive"]),
      blocked: sanitizeOriginPath(report["blocked-uri"] ?? report["blockedURL"]),
      document: sanitizeOriginPath(report["document-uri"] ?? report["documentURL"]),
      disposition: sanitizeDirective(report["disposition"]),
    })
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 })
  }

  return new NextResponse(null, { status: 204 })
}
