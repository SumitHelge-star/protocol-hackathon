import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { submitAnalystFeedback } from "@/lib/db/memory"

const feedbackSchema = z.object({
  incidentId: z.string().min(1).max(128),
  aiInvestigationId: z.string().max(128).nullable().optional(),
  rating: z.number().int().min(1).max(5).nullable().optional(),
  helpful: z.boolean().nullable().optional(),
  verdict: z.enum(["true_positive", "false_positive", "unclear"]).default("unclear"),
  note: z.string().max(500).optional().default(""),
  scope: z.enum(["user", "ip", "rule", "org"]).optional(),
  key: z.string().max(128).optional(),
  actionType: z.string().max(64).nullable().optional(),
  ruleIds: z.array(z.string().max(32)).max(16).optional(),
})

export async function POST(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const body = await parseJsonBody(request, feedbackSchema)
    const result = await submitAnalystFeedback(client, org, body)
    return NextResponse.json(result, { status: 201 })
  } catch (err) {
    return handleApiError(err)
  }
}
