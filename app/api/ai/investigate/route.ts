import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { callAgentInvestigate } from "@/lib/ai/client"
import {
  buildIncidentBundle,
  followUpContextSchema,
} from "@/lib/ai/contracts"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { enforceDurableRateLimit } from "@/lib/api/security"
import { getLatestAiInvestigation, saveAiInvestigation } from "@/lib/db/ai"
import { getIncidentDetail } from "@/lib/db/incidents"
import {
  getOrgPreferences,
  listDecisionOutcomes,
  selectRelevantMemories,
} from "@/lib/db/memory"
import { rankActionCandidates, ruleSignatureFromAlerts } from "@/lib/personalization"
import { getSupabaseServerClient } from "@/lib/supabase/server"

const postSchema = z.object({
  incidentId: z.string().min(1),
  maskPii: z.boolean().optional().default(false),
  followUp: followUpContextSchema.nullable().optional(),
})

const querySchema = z.object({
  incidentId: z.string().min(1),
})

export async function GET(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    const { incidentId } = querySchema.parse(Object.fromEntries(request.nextUrl.searchParams.entries()))
    const latest = await getLatestAiInvestigation(client, org, incidentId)
    return NextResponse.json({ investigation: latest })
  } catch (err) {
    return handleApiError(err)
  }
}

export async function POST(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    const limited = await enforceDurableRateLimit({
      client,
      routeGroup: "ai-inv",
      sessionOrg: org,
      request,
      maxRequests: 20,
      windowSeconds: 60,
      failMode: "closed",
    })
    if (limited) return limited
    const { incidentId, maskPii, followUp } = await parseJsonBody(request, postSchema)

    const detail = await getIncidentDetail(client, org, incidentId)
    if (!detail) {
      return NextResponse.json({ error: `Incident ${incidentId} not found` }, { status: 404 })
    }

    const [memories, outcomes, preferences] = await Promise.all([
      selectRelevantMemories(client, org, detail.incident, detail.alerts).catch(() => []),
      listDecisionOutcomes(client, org, ruleSignatureFromAlerts(detail.alerts)).catch(() => []),
      getOrgPreferences(client, org).catch(() => null),
    ])

    const bundle = buildIncidentBundle({
      org,
      incident: detail.incident,
      alerts: detail.alerts,
      events: detail.events,
      maskPii,
      followUp: followUp ?? null,
      memories,
      outcomes,
      preferences,
    })

    const rankedCandidates = rankActionCandidates(
      bundle.action_candidates,
      ruleSignatureFromAlerts(detail.alerts),
      outcomes,
      preferences,
    )
    const personalizationReasons = Object.fromEntries(
      rankedCandidates.map((r) => [r.action_type, r.personalizationReason]),
    )

    const result = await callAgentInvestigate({
      bundle,
      incident: detail.incident,
      alerts: detail.alerts,
      events: detail.events,
    })
    if (Object.keys(personalizationReasons).length > 0 && !result.personalization_reasons) {
      result.personalization_reasons = personalizationReasons
    }

    const supabase = getSupabaseServerClient()
    if (supabase) {
      try {
        const saved = await saveAiInvestigation(supabase, org, incidentId, result)
        return NextResponse.json(saved)
      } catch {
        // Non-fatal if persistence write fails; still return investigation
      }
    }

    return NextResponse.json(result)
  } catch (err) {
    // Preserve 400 / 404 client validation errors
    if (err && typeof err === "object" && "status" in err && (err as { status?: number }).status === 404) {
      return handleApiError(err)
    }
    return handleApiError(err)
  }
}
