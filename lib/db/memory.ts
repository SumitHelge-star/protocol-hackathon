import type { DecisionOutcomeRecord, OrgPreferenceConfig } from "@/lib/personalization"
import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { Alert, Incident, ResponseActionType, Severity } from "@/lib/types"
import type { Json } from "@/types/database"

export type MemoryScope = "user" | "ip" | "rule" | "org"
export type FeedbackVerdict = "true_positive" | "false_positive" | "unclear"

export interface AgentMemoryItem {
  id: string
  org: string
  scope: MemoryScope
  key: string
  value: string
  sourceFeedbackId: string | null
  createdAt: string
  expiresAt: string
  active: boolean
}

export interface AnalystFeedbackRecord {
  id: string
  org: string
  incidentId: string
  aiInvestigationId: string | null
  rating: number | null
  helpful: boolean | null
  verdict: FeedbackVerdict
  note: string
  createdAt: string
}

export function sanitizeMemoryText(text: string, maxLen = 500): string {
  let out = ""
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i)
    if (
      code <= 0x1f ||
      code === 0x7f ||
      (code >= 0x200b && code <= 0x200f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2060 && code <= 0x206f) ||
      code === 0xfeff
    ) {
      out += " "
    } else {
      out += text[i]
    }
  }
  return out.replace(/\s+/g, " ").trim().slice(0, maxLen)
}

export async function submitAnalystFeedback(
  client: TypedSupabaseClient,
  org: string,
  input: {
    incidentId: string
    aiInvestigationId?: string | null
    rating?: number | null
    helpful?: boolean | null
    verdict: FeedbackVerdict
    note?: string
    scope?: MemoryScope
    key?: string
    actionType?: string | null
    ruleIds?: string[]
  },
): Promise<{ feedback: AnalystFeedbackRecord; memory: AgentMemoryItem | null }> {
  const now = new Date()
  const nowIso = now.toISOString().replace(".000Z", "Z")
  const fbId = `FB-${now.getTime().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
  const cleanNote = sanitizeMemoryText(input.note ?? "", 500)

  const { error: fbErr } = await client.from("analyst_feedback").insert({
    id: fbId,
    org,
    incident_id: input.incidentId,
    ai_investigation_id: input.aiInvestigationId ?? null,
    rating: input.rating ?? null,
    helpful: input.helpful ?? null,
    verdict: input.verdict,
    note: cleanNote,
    action_type: input.actionType ?? null,
    rule_ids: (input.ruleIds ?? []) as unknown as NonNullable<Json>,
    created_at: nowIso,
  })
  if (fbErr) throw fbErr

  let createdMemory: AgentMemoryItem | null = null
  if (cleanNote.length > 0) {
    const scope: MemoryScope = input.scope ?? "org"
    const key = sanitizeMemoryText(input.key ?? org, 128) || org
    const memId = `MEM-${now.getTime().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
    const expiresAt = new Date(now.getTime() + 30 * 24 * 3600 * 1000)
      .toISOString()
      .replace(".000Z", "Z")

    const { error: memErr } = await client.from("agent_memories").insert({
      id: memId,
      org,
      scope,
      key,
      value: cleanNote,
      source_feedback_id: fbId,
      created_at: nowIso,
      expires_at: expiresAt,
      active: true,
    })
    if (memErr) throw memErr

    createdMemory = {
      id: memId,
      org,
      scope,
      key,
      value: cleanNote,
      sourceFeedbackId: fbId,
      createdAt: nowIso,
      expiresAt,
      active: true,
    }
  }

  return {
    feedback: {
      id: fbId,
      org,
      incidentId: input.incidentId,
      aiInvestigationId: input.aiInvestigationId ?? null,
      rating: input.rating ?? null,
      helpful: input.helpful ?? null,
      verdict: input.verdict,
      note: cleanNote,
      createdAt: nowIso,
    },
    memory: createdMemory,
  }
}

export async function listActiveMemories(
  client: TypedSupabaseClient,
  org: string,
): Promise<AgentMemoryItem[]> {
  const nowIso = new Date().toISOString()
  const { data, error } = await client
    .from("agent_memories")
    .select("*")
    .eq("org", org)
    .eq("active", true)
    .gt("expires_at", nowIso)
    .order("created_at", { ascending: false })
  if (error) throw error
  return (data ?? []).map((r) => ({
    id: r.id,
    org: r.org,
    scope: r.scope as MemoryScope,
    key: r.key,
    value: r.value,
    sourceFeedbackId: r.source_feedback_id,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
    active: r.active,
  }))
}

export async function selectRelevantMemories(
  client: TypedSupabaseClient,
  org: string,
  incident: Pick<Incident, "user" | "ips">,
  alerts: Pick<Alert, "ruleId">[],
  maxNotes = 5,
): Promise<AgentMemoryItem[]> {
  const all = await listActiveMemories(client, org)
  if (all.length === 0) return []
  const ips = new Set(incident.ips)
  const rules = new Set<string>(alerts.map((a) => a.ruleId))

  const matched = all.filter((m) => {
    if (m.scope === "user") return m.key === incident.user
    if (m.scope === "ip") return ips.has(m.key)
    if (m.scope === "rule") return rules.has(m.key)
    return m.scope === "org"
  })
  return matched.slice(0, maxNotes)
}

export async function deleteMemory(
  client: TypedSupabaseClient,
  org: string,
  memoryId: string,
): Promise<boolean> {
  const { data, error } = await client
    .from("agent_memories")
    .update({ active: false })
    .eq("org", org)
    .eq("id", memoryId)
    .select("id")
  if (error) throw error
  return (data ?? []).length > 0
}

export async function clearAllMemories(
  client: TypedSupabaseClient,
  org: string,
): Promise<number> {
  const { data, error } = await client
    .from("agent_memories")
    .update({ active: false })
    .eq("org", org)
    .eq("active", true)
    .select("id")
  if (error) throw error
  return (data ?? []).length
}

export async function recordDecisionOutcome(
  client: TypedSupabaseClient,
  org: string,
  input: {
    incidentId: string
    ruleSignature: string
    severity: Severity
    actionType: ResponseActionType
    decision: "Approved" | "Rejected"
    createdAt?: string
  },
): Promise<void> {
  const nowIso = input.createdAt ?? new Date().toISOString().replace(".000Z", "Z")
  const id = `OUT-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
  const { error } = await client.from("decision_outcomes").insert({
    id,
    org,
    incident_id: input.incidentId,
    rule_signature: input.ruleSignature,
    severity: input.severity,
    action_type: input.actionType,
    decision: input.decision,
    created_at: nowIso,
  })
  if (error) throw error
}

export async function listDecisionOutcomes(
  client: TypedSupabaseClient,
  org: string,
  ruleSignature?: string,
): Promise<DecisionOutcomeRecord[]> {
  let query = client
    .from("decision_outcomes")
    .select("rule_signature, severity, action_type, decision")
    .eq("org", org)
    .order("created_at", { ascending: false })
    .limit(500)
  if (ruleSignature) {
    query = query.eq("rule_signature", ruleSignature)
  }
  const { data, error } = await query
  if (error) throw error
  return (data ?? []).map((r) => ({
    ruleSignature: r.rule_signature,
    severity: r.severity as Severity,
    actionType: r.action_type as ResponseActionType,
    decision: r.decision === "Approved" ? "Approved" : "Rejected",
  }))
}

export async function getOrgPreferences(
  client: TypedSupabaseClient,
  org: string,
): Promise<OrgPreferenceConfig> {
  const { data, error } = await client
    .from("org_preferences")
    .select("*")
    .eq("org", org)
    .maybeSingle()
  if (error) throw error
  if (!data) {
    return { preferredActionOrder: [], liveMaskDefault: true }
  }
  return {
    preferredActionOrder: Array.isArray(data.preferred_action_order)
      ? (data.preferred_action_order as ResponseActionType[])
      : [],
    liveMaskDefault: data.live_mask_default,
  }
}

export async function upsertOrgPreferences(
  client: TypedSupabaseClient,
  org: string,
  prefs: Partial<OrgPreferenceConfig>,
): Promise<OrgPreferenceConfig> {
  const current = await getOrgPreferences(client, org)
  const merged: OrgPreferenceConfig = {
    preferredActionOrder: prefs.preferredActionOrder ?? current.preferredActionOrder,
    liveMaskDefault: prefs.liveMaskDefault ?? current.liveMaskDefault,
  }
  const { error } = await client.from("org_preferences").upsert(
    {
      org,
      preferred_action_order: merged.preferredActionOrder as unknown as NonNullable<Json>,
      live_mask_default: merged.liveMaskDefault,
      updated_at: new Date().toISOString().replace(".000Z", "Z"),
    },
    { onConflict: "org" },
  )
  if (error) throw error
  return merged
}
