import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { AuditEntry } from "@/lib/types"
import type { Json } from "@/types/database"
import { mapAuditRow } from "./mappers"

export async function listAuditEntries(client: TypedSupabaseClient, org: string, limit = 200): Promise<AuditEntry[]> {
  const { data, error } = await client
    .from("audit_log")
    .select("*")
    .eq("org", org)
    .order("ts", { ascending: true })
    .order("id", { ascending: true })
    .limit(limit)
  if (error) throw error
  return (data ?? []).map(mapAuditRow)
}

export async function insertAuditEntry(
  client: TypedSupabaseClient,
  org: string,
  entry: {
    ts: string
    actor: string
    action: string
    entityType: string
    entityId: string
    incidentId?: string | null
    actionId?: string | null
    what: string
    extra?: Record<string, Json>
  },
): Promise<AuditEntry> {
  const { data, error } = await client
    .from("audit_log")
    .insert({
      org,
      ts: entry.ts,
      actor: entry.actor,
      action: entry.action,
      entity_type: entry.entityType,
      entity_id: entry.entityId,
      incident_id: entry.incidentId ?? null,
      action_id: entry.actionId ?? null,
      details: { ...(entry.extra ?? {}), what: entry.what },
    })
    .select("*")
    .single()
  if (error) throw error
  return mapAuditRow(data)
}
