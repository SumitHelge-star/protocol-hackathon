import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { runCorrelationService } from "@/lib/db/service"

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
    const result = await runCorrelationService(client, org, parsed ?? {})
    return NextResponse.json(result)
  } catch (err) {
    return handleApiError(err)
  }
}
