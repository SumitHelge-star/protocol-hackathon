import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { runDetectionService } from "@/lib/db/service"

const bodySchema = z
  .object({
    uptoTs: z.string().datetime().optional(),
  })
  .optional()

export async function POST(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const parsed = await parseJsonBody(request, bodySchema, { allowEmpty: true })
    const result = await runDetectionService(client, org, parsed ?? {})
    return NextResponse.json({ alerts: result.alerts, totalEvents: result.totalEvents })
  } catch (err) {
    return handleApiError(err)
  }
}
