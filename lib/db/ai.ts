import type { AiInvestigationResult } from "@/lib/ai/contracts"
import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { Json } from "@/types/database"

export async function saveAiInvestigation(
  client: TypedSupabaseClient,
  org: string,
  incidentId: string,
  result: AiInvestigationResult,
): Promise<AiInvestigationResult> {
  const id = result.id ?? `AI-${incidentId}-${Date.now().toString(36)}`
  const mode = incidentId.startsWith("LIVE-") ? "live" : "demo"
  const createdAt = result.created_at ?? new Date().toISOString().replace(".000Z", "Z")

  const { error } = await client.from("ai_investigations").upsert(
    {
      id,
      org,
      incident_id: incidentId,
      mode,
      source: result.source,
      report: result.report as unknown as NonNullable<Json>,
      proposed_action: (result.proposed_action ?? {}) as unknown as NonNullable<Json>,
      guardrail_notes: result.guardrail_notes as unknown as NonNullable<Json>,
      created_at: createdAt,
    },
    { onConflict: "org,id" },
  )
  if (error) throw error
  return { ...result, id, created_at: createdAt }
}

export async function getLatestAiInvestigation(
  client: TypedSupabaseClient,
  org: string,
  incidentId: string,
): Promise<AiInvestigationResult | null> {
  const { data, error } = await client
    .from("ai_investigations")
    .select("*")
    .eq("org", org)
    .eq("incident_id", incidentId)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle()
  if (error) throw error
  if (!data) return null

  const rawAction = data.proposed_action as unknown as Record<string, unknown> | null
  const proposedAction =
    rawAction && typeof rawAction === "object" && typeof rawAction.action_type === "string"
      ? (rawAction as unknown as AiInvestigationResult["proposed_action"])
      : null

  const reportData = data.report as unknown as AiInvestigationResult["report"]
  return {
    id: data.id,
    source: data.source === "gemini" ? "gemini" : "template",
    thread_id: `${org}:${incidentId}`,
    status: "awaiting_approval",
    report: reportData,
    proposed_action: proposedAction,
    knowledge_citations: reportData?.knowledge_citations ?? [],
    guardrail_notes: Array.isArray(data.guardrail_notes) ? (data.guardrail_notes as string[]) : [],
    timings: {},
    cached: false,
    created_at: data.created_at,
  }
}
