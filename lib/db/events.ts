import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { LogEvent, Severity } from "@/lib/types"
import type { TablesInsert } from "@/types/database"
import { mapLogEventRow } from "./mappers"

export type EventBatch = "initial" | "followup_clean" | "followup_persistent" | "response"

export interface EventFilters {
  from?: string
  to?: string
  user?: string
  ip?: string
  severity?: Severity
  limit?: number
  offset?: number
}

export function toLogEventInsert(
  event: LogEvent,
  org: string,
  batch: EventBatch,
  isActive: boolean,
): TablesInsert<"log_events"> {
  return {
    id: event.id,
    org,
    ts: event.timestamp,
    source: event.source,
    event_type: event.eventType,
    username: event.user,
    ip: event.ip,
    country: event.country,
    device: event.device,
    resource: event.resource ?? null,
    status: event.status,
    raw_line: event.rawLine,
    batch,
    is_active: isActive,
  }
}

export async function listActiveEvents(
  client: TypedSupabaseClient,
  org: string,
  filters: EventFilters = {},
): Promise<{ events: LogEvent[]; total: number }> {
  let matchingEventIds: string[] | null = null
  if (filters.severity) {
    const { data: sevAlerts, error: sevErr } = await client
      .from("alerts")
      .select("id")
      .eq("org", org)
      .eq("severity", filters.severity)
    if (sevErr) throw sevErr
    const alertIds = (sevAlerts ?? []).map((a) => a.id)
    if (alertIds.length === 0) return { events: [], total: 0 }

    const { data: links, error: linkErr } = await client
      .from("alert_events")
      .select("event_id")
      .eq("org", org)
      .in("alert_id", alertIds)
    if (linkErr) throw linkErr
    matchingEventIds = [...new Set((links ?? []).map((l) => l.event_id))]
    if (matchingEventIds.length === 0) return { events: [], total: 0 }
  }

  let query = client
    .from("log_events")
    .select("*", { count: "exact" })
    .eq("org", org)
    .eq("is_active", true)
    .order("ts", { ascending: true })
    .order("id", { ascending: true })

  if (filters.from) query = query.gte("ts", filters.from)
  if (filters.to) query = query.lte("ts", filters.to)
  if (filters.user) query = query.eq("username", filters.user)
  if (filters.ip) query = query.eq("ip", filters.ip)
  if (matchingEventIds) query = query.in("id", matchingEventIds)

  const limit = filters.limit ?? 500
  const offset = filters.offset ?? 0
  query = query.range(offset, offset + limit - 1)

  const { data, error, count } = await query
  if (error) throw error
  return {
    events: (data ?? []).map(mapLogEventRow),
    total: count ?? (data ?? []).length,
  }
}

export async function listBatchTemplates(
  client: TypedSupabaseClient,
  org: string,
  batch: "followup_clean" | "followup_persistent",
): Promise<LogEvent[]> {
  const { data, error } = await client
    .from("log_events")
    .select("*")
    .eq("org", org)
    .eq("batch", batch)
    .eq("is_active", false)
    .order("ts", { ascending: true })
    .order("id", { ascending: true })
  if (error) throw error
  return (data ?? []).map(mapLogEventRow)
}

export async function upsertLogEvents(
  client: TypedSupabaseClient,
  org: string,
  events: LogEvent[],
  batch: EventBatch,
  isActive: boolean,
): Promise<void> {
  if (events.length === 0) return
  const rows = events.map((e) => toLogEventInsert(e, org, batch, isActive))
  const { error } = await client.from("log_events").upsert(rows, { onConflict: "org,id" })
  if (error) throw error
}
