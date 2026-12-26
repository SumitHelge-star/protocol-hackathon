import { buildFollowUpBatch, SEED_EVENTS } from "@/lib/data"
import type { AppMode } from "@/lib/types"
import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { TablesInsert } from "@/types/database"
import { toLogEventInsert, upsertLogEvents } from "./events"

export const TEMPLATE_ORG = "template"
const TEMPLATE_START_ISO = "2026-12-19T10:00:00Z"
const SEEDED_CACHE_TTL_MS = 60_000
const seededOrgCacheByClient = new WeakMap<object, Map<string, number>>()

function getClientSeedCache(client: TypedSupabaseClient): Map<string, number> {
  let map = seededOrgCacheByClient.get(client)
  if (!map) {
    map = new Map<string, number>()
    seededOrgCacheByClient.set(client, map)
  }
  return map
}

function markOrgSeeded(client: TypedSupabaseClient, org: string): void {
  getClientSeedCache(client).set(org, Date.now() + SEEDED_CACHE_TTL_MS)
}

function isOrgCachedSeeded(client: TypedSupabaseClient, org: string): boolean {
  const map = seededOrgCacheByClient.get(client)
  const exp = map?.get(org)
  if (!exp) return false
  if (Date.now() > exp) {
    map?.delete(org)
    return false
  }
  return true
}

function buildTemplateRows(org: string): TablesInsert<"log_events">[] {
  const initialRows = SEED_EVENTS.map((e) => toLogEventInsert(e, org, "initial", true))
  const cleanTemplates = buildFollowUpBatch("clean", 0, TEMPLATE_START_ISO).map((e, i) =>
    toLogEventInsert(
      { ...e, id: `EVT-TPL-CLEAN-${String(i + 1).padStart(2, "0")}` },
      org,
      "followup_clean",
      false,
    ),
  )
  const persistentTemplates = buildFollowUpBatch("persistent", 0, TEMPLATE_START_ISO).map((e, i) =>
    toLogEventInsert(
      { ...e, id: `EVT-TPL-PERSIST-${String(i + 1).padStart(2, "0")}` },
      org,
      "followup_persistent",
      false,
    ),
  )
  return [...initialRows, ...cleanTemplates, ...persistentTemplates]
}

export async function seedTemplateData(
  client: TypedSupabaseClient,
): Promise<{ initialCount: number; followUpTemplateCount: number }> {
  const rows = buildTemplateRows(TEMPLATE_ORG)
  const { error } = await client.from("log_events").upsert(rows, { onConflict: "org,id" })
  if (error) throw error
  return {
    initialCount: SEED_EVENTS.length,
    followUpTemplateCount: rows.length - SEED_EVENTS.length,
  }
}

export async function seedDemoData(
  client: TypedSupabaseClient,
  org: string,
): Promise<{ initialCount: number; followUpTemplateCount: number }> {
  if (org === TEMPLATE_ORG) {
    return seedTemplateData(client)
  }

  // Prefer cloning from the immutable `template` org rows if present in Postgres.
  const { data: templateRows, error: tplErr } = await client
    .from("log_events")
    .select("*")
    .eq("org", TEMPLATE_ORG)
    .in("batch", ["initial", "followup_clean", "followup_persistent"])
    .order("ts", { ascending: true })
    .order("id", { ascending: true })
  if (tplErr) throw tplErr

  let rowsToUpsert: TablesInsert<"log_events">[]
  if (templateRows && templateRows.length > 0) {
    rowsToUpsert = templateRows.map((r) => ({
      id: r.id,
      org,
      ts: r.ts,
      source: r.source,
      event_type: r.event_type,
      username: r.username,
      ip: r.ip,
      country: r.country,
      device: r.device,
      resource: r.resource,
      status: r.status,
      raw_line: r.raw_line,
      batch: r.batch,
      source_kind: r.source_kind ?? "synthetic",
      is_active: r.batch === "initial",
    }))
  } else {
    // Bootstrap template rows as well so subsequent sessions clone directly from Postgres templates.
    await seedTemplateData(client)
    rowsToUpsert = buildTemplateRows(org)
  }

  const { error: upsertErr } = await client.from("log_events").upsert(rowsToUpsert, { onConflict: "org,id" })
  if (upsertErr) throw upsertErr

  const { error: sessErr } = await client
    .from("demo_sessions")
    .upsert({ org, last_seen_at: new Date().toISOString() }, { onConflict: "org" })
  if (sessErr) throw sessErr
  markOrgSeeded(client, org)

  const initialCount = rowsToUpsert.filter((r) => r.batch === "initial").length
  return {
    initialCount,
    followUpTemplateCount: rowsToUpsert.length - initialCount,
  }
}

/**
 * Lazily seeds a new session/org on first use without ever wiping existing session rows.
 */
export async function ensureSessionSeeded(client: TypedSupabaseClient, org: string): Promise<void> {
  if (org === TEMPLATE_ORG) return
  if (isOrgCachedSeeded(client, org)) return
  const { data: session, error: sessErr } = await client
    .from("demo_sessions")
    .select("org")
    .eq("org", org)
    .maybeSingle()
  if (sessErr) throw sessErr

  if (session) {
    markOrgSeeded(client, org)
    void client
      .from("demo_sessions")
      .update({ last_seen_at: new Date().toISOString() })
      .eq("org", org)
    return
  }

  // Also check if rows already exist for this org (e.g., seeded before demo_sessions tracking)
  const { count, error: countErr } = await client
    .from("log_events")
    .select("id", { count: "exact", head: true })
    .eq("org", org)
  if (countErr) throw countErr

  if ((count ?? 0) > 0) {
    const { error: upErr } = await client
      .from("demo_sessions")
      .upsert({ org, last_seen_at: new Date().toISOString() }, { onConflict: "org" })
    if (upErr) throw upErr
    markOrgSeeded(client, org)
    return
  }

  await seedDemoData(client, org)
}

export async function resetDemoData(
  client: TypedSupabaseClient,
  org: string,
  mode: AppMode = "demo",
): Promise<{ initialCount: number; followUpTemplateCount: number }> {
  if (org === TEMPLATE_ORG) {
    throw new Error("Cannot reset immutable template org")
  }
  getClientSeedCache(client).delete(org)

  const [{ data: incRows, error: incSelErr }, { data: alertRows, error: alertSelErr }, { data: auditRows, error: audSelErr }] =
    await Promise.all([
      client.from("incidents").select("id, mode").eq("org", org),
      client.from("alerts").select("id, mode").eq("org", org),
      client.from("audit_log").select("id, incident_id, action").eq("org", org),
    ])
  if (incSelErr) throw incSelErr
  if (alertSelErr) throw alertSelErr
  if (audSelErr) throw audSelErr

  const targetIncIds = (incRows ?? []).filter((r) => (r.mode ?? "demo") === mode).map((r) => r.id)
  const targetAlertIds = (alertRows ?? []).filter((r) => (r.mode ?? "demo") === mode).map((r) => r.id)

  const targetAuditIds = (auditRows ?? [])
    .filter((r) => {
      if (mode === "live") {
        return (r.incident_id && targetIncIds.includes(r.incident_id)) || r.action.startsWith("live_")
      }
      return (r.incident_id && targetIncIds.includes(r.incident_id)) || (!r.incident_id && !r.action.startsWith("live_"))
    })
    .map((r) => r.id)

  if (targetAuditIds.length > 0) {
    const { error } = await client.from("audit_log").delete().eq("org", org).in("id", targetAuditIds)
    if (error) throw error
  }

  if (targetIncIds.length > 0) {
    const { data: fRows, error: fSelErr } = await client
      .from("findings")
      .select("id")
      .eq("org", org)
      .in("incident_id", targetIncIds)
    if (fSelErr) throw fSelErr
    const targetFindingIds = (fRows ?? []).map((f) => f.id)

    if (targetFindingIds.length > 0) {
      const { error: feErr } = await client
        .from("finding_events")
        .delete()
        .eq("org", org)
        .in("finding_id", targetFindingIds)
      if (feErr) throw feErr
    }

    await Promise.all([
      client.from("analyst_feedback").delete().eq("org", org).in("incident_id", targetIncIds),
      client.from("decision_outcomes").delete().eq("org", org).in("incident_id", targetIncIds),
      client.from("ai_investigations").delete().eq("org", org).in("incident_id", targetIncIds),
      client.from("verification_runs").delete().eq("org", org).in("incident_id", targetIncIds),
      client.from("findings").delete().eq("org", org).in("incident_id", targetIncIds),
      client.from("incident_alerts").delete().eq("org", org).in("incident_id", targetIncIds),
      client.from("agent_memories").delete().eq("org", org),
      client.from("org_preferences").delete().eq("org", org),
    ]).then((results) => {
      for (const r of results) {
        if (r.error) throw r.error
      }
    })
  } else {
    await Promise.all([
      client.from("agent_memories").delete().eq("org", org),
      client.from("analyst_feedback").delete().eq("org", org),
      client.from("decision_outcomes").delete().eq("org", org),
      client.from("org_preferences").delete().eq("org", org),
    ])
  }

  const parentDeletes: Array<PromiseLike<{ error: unknown }>> = [
    client.from("response_actions").delete().eq("org", org).eq("mode", mode),
  ]
  if (targetAlertIds.length > 0) {
    parentDeletes.push(client.from("alert_events").delete().eq("org", org).in("alert_id", targetAlertIds))
  }
  const parentResults = await Promise.all(parentDeletes)
  for (const r of parentResults) {
    if (r.error) throw r.error
  }

  const [incDel, alertDel] = await Promise.all([
    client.from("incidents").delete().eq("org", org).eq("mode", mode),
    client.from("alerts").delete().eq("org", org).eq("mode", mode),
  ])
  if (incDel.error) throw incDel.error
  if (alertDel.error) throw alertDel.error

  if (mode === "live") {
    const [delLiveEvt, delLiveResp, delSrc] = await Promise.all([
      client.from("log_events").delete().eq("org", org).in("source_kind", ["github", "upload"]),
      client.from("log_events").delete().eq("org", org).in("batch", ["live_response", "live_followup"]),
      client.from("ingest_sources").delete().eq("org", org),
    ])
    if (delLiveEvt.error) throw delLiveEvt.error
    if (delLiveResp.error) throw delLiveResp.error
    if (delSrc.error) throw delSrc.error

    return { initialCount: 0, followUpTemplateCount: 0 }
  }

  const [delResp, delActiveFollowUp] = await Promise.all([
    client
      .from("log_events")
      .delete()
      .eq("org", org)
      .eq("source_kind", "synthetic")
      .eq("batch", "response"),
    client
      .from("log_events")
      .delete()
      .eq("org", org)
      .eq("source_kind", "synthetic")
      .eq("is_active", true)
      .in("batch", ["followup_clean", "followup_persistent"]),
  ])
  if (delResp.error) throw delResp.error
  if (delActiveFollowUp.error) throw delActiveFollowUp.error

  // Re-ensure initial & inactive template rows exist for this org
  await upsertLogEvents(client, org, SEED_EVENTS, "initial", true)
  return seedDemoData(client, org)
}
