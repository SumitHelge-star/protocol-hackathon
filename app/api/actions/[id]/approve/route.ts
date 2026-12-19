import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { approveActionService } from "@/lib/db/service"

const bodySchema = z
  .object({
    decidedBy: z.string().trim().min(1).default("analyst.oncall"),
  })
  .default({ decidedBy: "analyst.oncall" })

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const { client, org } = requireSupabase(request, { requiredSession: true })
    const { id } = await context.params
    const { decidedBy } = await parseJsonBody(request, bodySchema, { allowEmpty: true })
    const result = await approveActionService(client, org, id, decidedBy)
    return NextResponse.json(result)
  } catch (err) {
    return handleApiError(err)
  }
}
