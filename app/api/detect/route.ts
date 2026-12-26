import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { runDetectionService } from "@/lib/db/service"

const querySchema = z.object({
  mode: z.enum(["demo", "live"]).default("demo"),
})

const bodySchema = z
  .object({
    uptoTs: z.string().datetime().optional(),
    mode: z.enum(["demo", "live"]).optional(),
  })
  .optional()

export async function POST(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    const query = querySchema.parse(Object.fromEntries(request.nextUrl.searchParams.entries()))
    const parsed = await parseJsonBody(request, bodySchema, { allowEmpty: true })
    const mode = parsed?.mode ?? query.mode
    if (mode === "demo") {
      await ensureSessionSeeded(client, org)
    }
    const result = await runDetectionService(client, org, { uptoTs: parsed?.uptoTs, mode })
    return NextResponse.json({ alerts: result.alerts, totalEvents: result.totalEvents })
  } catch (err) {
    return handleApiError(err)
  }
}
