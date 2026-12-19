import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { proposeActionService } from "@/lib/db/service"

const bodySchema = z
  .object({
    actor: z.string().trim().min(1).default("analyst.oncall"),
  })
  .default({ actor: "analyst.oncall" })

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const { client, org } = requireSupabase(request)
    const { id } = await context.params
    const { actor } = await parseJsonBody(request, bodySchema, { allowEmpty: true })
    const result = await proposeActionService(client, org, id, actor)
    return NextResponse.json(result, { status: 201 })
  } catch (err) {
    return handleApiError(err)
  }
}
