import { buildFollowUpBatch, SEED_EVENTS } from "@/lib/data"
import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { TablesInsert } from "@/types/database"
import { toLogEventInsert, upsertLogEvents } from "./events"

export const TEMPLATE_ORG = "template"
const TEMPLATE_START_ISO = "2026-12-19T10:00:00Z"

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
  const { data: session, error: sessErr } = await client
    .from("demo_sessions")
    .select("org")
    .eq("org", org)
    .maybeSingle()
  if (sessErr) throw sessErr

  if (session) {
    await client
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
    await client
      .from("demo_sessions")
      .upsert({ org, last_seen_at: new Date().toISOString() }, { onConflict: "org" })
    return
  }

  await seedDemoData(client, org)
}

export async function resetDemoData(
  client: TypedSupabaseClient,
  org: string,
): Promise<{ initialCount: number; followUpTemplateCount: number }> {
  if (org === TEMPLATE_ORG) {
    throw new Error("Cannot reset immutable template org")
  }

  // Delete derived tables scoped strictly to the caller's `org` (never touching other sessions or `template`).
  const derivedTables = [
    "verification_runs",
    "audit_log",
    "response_actions",
    "finding_events",
    "findings",
    "incident_alerts",
    "incidents",
    "alert_events",
    "alerts",
  ] as const

  for (const table of derivedTables) {
    const { error } = await client.from(table).delete().eq("org", org)
    if (error) throw error
  }

  const { error: delRespErr } = await client.from("log_events").delete().eq("org", org).eq("batch", "response")
  if (delRespErr) throw delRespErr

  const { error: delActiveFollowUpErr } = await client
    .from("log_events")
    .delete()
    .eq("org", org)
    .eq("is_active", true)
    .in("batch", ["followup_clean", "followup_persistent"])
  if (delActiveFollowUpErr) throw delActiveFollowUpErr

  // Re-ensure initial & inactive template rows exist for this org
  await upsertLogEvents(client, org, SEED_EVENTS, "initial", true)
  return seedDemoData(client, org)
}
