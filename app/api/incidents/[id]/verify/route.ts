import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { bestEffortResumeAgent } from "@/lib/ai/client"
import { buildFollowUpFromVerify } from "@/lib/ai/contracts"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { verifyIncidentService } from "@/lib/db/service"

const bodySchema = z.object({
  scenario: z.enum(["clean", "persistent"]),
})

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const { client, org } = requireSupabase(request)
    const { id } = await context.params
    const body = await parseJsonBody(request, bodySchema)
    const result = await verifyIncidentService(client, org, id, body.scenario)
    const followUp = buildFollowUpFromVerify({
      scenario: body.scenario,
      outcome: result.verificationRun.outcome,
      eventIds: result.verificationRun.eventIds,
      offendingEventIds: result.verificationRun.offendingEventIds,
      ruleId: result.alerts.find((a) => a.ruleId === "R6" || a.ruleId === "G6")?.ruleId ?? null,
    })
    const aiExplanation = await bestEffortResumeAgent({
      org,
      incidentId: id,
      decision: "approve",
      decidedBy: "analyst.oncall",
      followUp,
    })
    return NextResponse.json({
      ...result,
      verificationRun: aiExplanation
        ? { ...result.verificationRun, aiExplanation: aiExplanation.explanation }
        : result.verificationRun,
      aiExplanation,
    })
  } catch (err) {
    return handleApiError(err)
  }
}
