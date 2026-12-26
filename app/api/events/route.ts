import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, requireSupabase } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { listActiveEvents } from "@/lib/db/events"

const querySchema = z.object({
  from: z.string().datetime().optional(),
  to: z.string().datetime().optional(),
  user: z.string().min(1).optional(),
  ip: z.string().min(1).optional(),
  severity: z.enum(["Critical", "High", "Medium", "Low"]).optional(),
  mode: z.enum(["demo", "live"]).default("demo"),
  sourceKind: z.enum(["synthetic", "github", "upload"]).optional(),
  limit: z.coerce.number().int().min(1).max(1000).default(500),
  offset: z.coerce.number().int().min(0).default(0),
})

export async function GET(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    const raw = Object.fromEntries(request.nextUrl.searchParams.entries())
    const filters = querySchema.parse(raw)
    if (filters.mode === "demo") {
      await ensureSessionSeeded(client, org)
    }
    const { events, total } = await listActiveEvents(client, org, filters)
    return NextResponse.json({ events, total, limit: filters.limit, offset: filters.offset })
  } catch (err) {
    return handleApiError(err)
  }
}
