import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { AppMode, LogEvent, Severity, SourceKind } from "@/lib/types"
import type { Json, TablesInsert } from "@/types/database"
import { mapLogEventRow } from "./mappers"

export type EventBatch = "initial" | "followup_clean" | "followup_persistent" | "response" | "live" | "live_followup"

export interface EventFilters {
  from?: string
  to?: string
  user?: string
  ip?: string
  severity?: Severity
  mode?: AppMode
  sourceKind?: SourceKind
  limit?: number
  offset?: number
  cursorTs?: string
  cursorId?: string
}

export function toLogEventInsert(
  event: LogEvent,
  org: string,
  batch: EventBatch,
  isActive: boolean,
  sourceKindOverride?: SourceKind,
): TablesInsert<"log_events"> {
  const sourceKind: SourceKind = sourceKindOverride ?? event.sourceKind ?? "synthetic"
  return {
    id: event.id,
    org,
    ts: event.timestamp,
    source: event.source,
    source_kind: sourceKind,
    external_id: event.externalId ?? null,
    raw_payload: (event.rawPayload ?? null) as Json | null,
    ingested_at: event.ingestedAt ?? new Date().toISOString(),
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
    let alertQuery = client
      .from("alerts")
      .select("id")
      .eq("org", org)
      .eq("severity", filters.severity)
    if (filters.mode) {
      alertQuery = alertQuery.eq("mode", filters.mode)
    }
    const { data: sevAlerts, error: sevErr } = await alertQuery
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

  if (filters.sourceKind) {
    query = query.eq("source_kind", filters.sourceKind)
  } else if (filters.mode === "live") {
    query = query.in("source_kind", ["github", "upload"])
  } else {
    query = query.eq("source_kind", "synthetic")
  }

  if (filters.from) query = query.gte("ts", filters.from)
  if (filters.to) query = query.lte("ts", filters.to)
  if (filters.user) query = query.eq("username", filters.user)
  if (filters.ip) query = query.eq("ip", filters.ip)
  if (matchingEventIds) query = query.in("id", matchingEventIds)

  const limit = filters.limit ?? 500
  if (filters.cursorTs && filters.cursorId) {
    // Keyset pagination matching idx_log_events_active_org_*_ts_id (avoids O(offset) scans)
    const safeTs = filters.cursorTs.replace(/[,()]/g, "")
    const safeId = filters.cursorId.replace(/[,()]/g, "")
    query = query.or(`ts.gt.${safeTs},and(ts.eq.${safeTs},id.gt.${safeId})`).limit(limit)
  } else {
    const offset = filters.offset ?? 0
    query = query.range(offset, offset + limit - 1)
  }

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
  sourceKindOverride?: SourceKind,
): Promise<void> {
  if (events.length === 0) return
  const rows = events.map((e) => toLogEventInsert(e, org, batch, isActive, sourceKindOverride))
  const { error } = await client.from("log_events").upsert(rows, { onConflict: "org,id" })
  if (error) throw error
}

export async function upsertLiveEvents(
  client: TypedSupabaseClient,
  org: string,
  events: LogEvent[],
  sourceKind: Exclude<SourceKind, "synthetic">,
  batch: "live" | "live_followup" = "live",
): Promise<{ accepted: number; duplicate: number }> {
  if (events.length === 0) return { accepted: 0, duplicate: 0 }

  // Deduplicate within the incoming batch by externalId (or id)
  const uniqueByKey = new Map<string, LogEvent>()
  let inBatchDuplicates = 0
  for (const ev of events) {
    const key = ev.externalId ?? ev.id
    if (uniqueByKey.has(key)) {
      inBatchDuplicates++
    } else {
      uniqueByKey.set(key, ev)
    }
  }
  const deduped = [...uniqueByKey.values()]
  const externalIds = deduped.map((e) => e.externalId).filter((x): x is string => Boolean(x))

  const existingExternalIds = new Set<string>()
  if (externalIds.length > 0) {
    const { data, error } = await client
      .from("log_events")
      .select("external_id")
      .eq("org", org)
      .eq("source_kind", sourceKind)
      .in("external_id", externalIds)
    if (error) throw error
    for (const row of data ?? []) {
      if (row.external_id) existingExternalIds.add(row.external_id)
    }
  }

  const rows = deduped.map((e) => toLogEventInsert(e, org, batch, true, sourceKind))
  const { error: upsertErr } = await client
    .from("log_events")
    .upsert(rows, { onConflict: "org,source_kind,external_id" })
  if (upsertErr) throw upsertErr

  const duplicate = existingExternalIds.size + inBatchDuplicates
  const accepted = Math.max(0, deduped.length - existingExternalIds.size)
  return { accepted, duplicate }
}
