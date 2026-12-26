import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { bestEffortResumeAgent } from "@/lib/ai/client"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { rejectActionService } from "@/lib/db/service"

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
    const result = await rejectActionService(client, org, id, decidedBy)
    // Best-effort HITL gate notification; rejection succeeds even if agent-service is down
    await bestEffortResumeAgent({
      org,
      incidentId: result.incident.id,
      decision: "reject",
      decidedBy,
    })
    return NextResponse.json(result)
  } catch (err) {
    return handleApiError(err)
  }
}
