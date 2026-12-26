import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { resetDemoData } from "@/lib/db/demo"

const querySchema = z.object({
  mode: z.enum(["demo", "live"]).default("demo"),
})

const bodySchema = z
  .object({
    mode: z.enum(["demo", "live"]).optional(),
  })
  .optional()

export async function POST(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request, { requiredSession: true })
    const query = querySchema.parse(Object.fromEntries(request.nextUrl.searchParams.entries()))
    const parsed = await parseJsonBody(request, bodySchema, { allowEmpty: true })
    const mode = parsed?.mode ?? query.mode
    const seeded = await resetDemoData(client, org, mode)
    return NextResponse.json({ ok: true, org, mode, ...seeded })
  } catch (err) {
    return handleApiError(err)
  }
}
