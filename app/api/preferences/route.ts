import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { aiActionTypeSchema } from "@/lib/ai/contracts"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { getOrgPreferences, listDecisionOutcomes, upsertOrgPreferences } from "@/lib/db/memory"
import { rankActionCandidates } from "@/lib/personalization"
import type { ResponseActionType } from "@/lib/types"

const prefSchema = z.object({
  preferredActionOrder: z.array(aiActionTypeSchema).max(8).optional(),
  liveMaskDefault: z.boolean().optional(),
})

export async function GET(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const preferences = await getOrgPreferences(client, org)
    const ruleSignature = request.nextUrl.searchParams.get("ruleSignature")?.trim()
    const rawActions = request.nextUrl.searchParams.get("actionTypes")?.trim()
    let reasons: Record<string, string> | undefined
    if (ruleSignature && rawActions) {
      const actionTypes = rawActions
        .split(",")
        .map((s) => s.trim())
        .filter((s): s is ResponseActionType => aiActionTypeSchema.safeParse(s).success)
      if (actionTypes.length > 0) {
        const outcomes = await listDecisionOutcomes(client, org, ruleSignature)
        const ranked = rankActionCandidates(
          actionTypes.map((action_type) => ({
            action_type,
            target: "target",
            title: action_type,
            rationale: action_type,
            evidence_event_ids: [],
          })),
          ruleSignature,
          outcomes,
          preferences,
        )
        reasons = Object.fromEntries(ranked.map((r) => [r.action_type, r.personalizationReason]))
      }
    }
    return NextResponse.json({ preferences, reasons })
  } catch (err) {
    return handleApiError(err)
  }
}

export async function POST(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const body = await parseJsonBody(request, prefSchema)
    const preferences = await upsertOrgPreferences(client, org, body)
    return NextResponse.json({ preferences })
  } catch (err) {
    return handleApiError(err)
  }
}
