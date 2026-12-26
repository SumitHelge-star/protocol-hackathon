import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { Alert, AppMode } from "@/lib/types"
import type { TablesInsert } from "@/types/database"
import { mapAlertRow } from "./mappers"

export async function listAlerts(
  client: TypedSupabaseClient,
  org: string,
  mode: AppMode = "demo",
): Promise<Alert[]> {
  const [{ data: alertRows, error: alertErr }, { data: linkRows, error: linkErr }] = await Promise.all([
    client
      .from("alerts")
      .select("*")
      .eq("org", org)
      .eq("mode", mode)
      .order("ts", { ascending: true })
      .order("rule_id", { ascending: true }),
    client.from("alert_events").select("alert_id, event_id").eq("org", org),
  ])
  if (alertErr) throw alertErr
  if (linkErr) throw linkErr

  const eventMap = new Map<string, string[]>()
  for (const link of linkRows ?? []) {
    const list = eventMap.get(link.alert_id) ?? []
    list.push(link.event_id)
    eventMap.set(link.alert_id, list)
  }

  return (alertRows ?? []).map((row) => mapAlertRow(row, eventMap.get(row.id) ?? []))
}

export async function upsertAlerts(
  client: TypedSupabaseClient,
  org: string,
  alerts: Alert[],
  mode: AppMode = "demo",
): Promise<void> {
  if (alerts.length === 0) return

  const alertRows: TablesInsert<"alerts">[] = alerts.map((a) => ({
    id: a.id,
    org,
    mode,
    rule_id: a.ruleId,
    rule_name: a.ruleName,
    severity: a.severity,
    confidence: a.confidence,
    mitre_id: a.mitre.id,
    mitre_name: a.mitre.name,
    username: a.user,
    ip: a.ip,
    device: a.device,
    ts: a.timestamp,
  }))

  const { error: alertErr } = await client.from("alerts").upsert(alertRows, { onConflict: "org,id" })
  if (alertErr) throw alertErr

  const linkRows: TablesInsert<"alert_events">[] = alerts.flatMap((a) =>
    a.eventIds.map((eventId) => ({ alert_id: a.id, event_id: eventId, org })),
  )
  if (linkRows.length > 0) {
    const { error: linkErr } = await client.from("alert_events").upsert(linkRows, { onConflict: "org,alert_id,event_id" })
    if (linkErr) throw linkErr
  }
}
