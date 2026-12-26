import { BASELINES, SOAR_IP } from "@/lib/data"
import { buildFindings, type Finding } from "@/lib/report"
import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { Alert, AppMode, AuditEntry, Containment, Incident, IncidentStatus, LogEvent, ResponseAction, VerifyResult } from "@/lib/types"
import type { TablesInsert } from "@/types/database"
import { listAlerts } from "./alerts"
import { mapAuditRow, mapIncidentRow, mapLogEventRow, mapResponseActionRow } from "./mappers"

export interface IncidentDetailBundle {
  incident: Incident
  alerts: Alert[]
  findings: Finding[]
  events: LogEvent[]
  actions: ResponseAction[]
  audit: AuditEntry[]
  verificationRuns: VerifyResult[]
  reopenedCount: number
  containedAt: string | null
}

function deriveIncidentEventIds(
  incidentUser: string,
  alertIds: string[],
  alertById: Map<string, Alert>,
  eventById: Map<string, LogEvent>,
  responseEvents: LogEvent[],
): string[] {
  const set = new Set<string>()
  for (const aid of alertIds) {
    for (const eid of alertById.get(aid)?.eventIds ?? []) set.add(eid)
  }
  for (const ev of responseEvents) {
    if (ev.user === incidentUser && ev.eventType === "session_revoked") set.add(ev.id)
  }
  return [...set].sort((a, b) => (eventById.get(a)?.timestamp ?? "").localeCompare(eventById.get(b)?.timestamp ?? ""))
}

export async function listIncidentsWithRelations(
  client: TypedSupabaseClient,
  org: string,
  mode?: AppMode,
): Promise<Incident[]> {
  let incQuery = client.from("incidents").select("*").eq("org", org).order("started_at", { ascending: true })
  if (mode) incQuery = incQuery.eq("mode", mode)

  const [{ data: incRows, error: incErr }, { data: linkRows, error: linkErr }, alerts] = await Promise.all([
    incQuery,
    client.from("incident_alerts").select("incident_id, alert_id").eq("org", org),
    listAlerts(client, org, mode),
  ])
  if (incErr) throw incErr
  if (linkErr) throw linkErr

  const alertById = new Map(alerts.map((a) => [a.id, a]))
  const alertIdsByInc = new Map<string, string[]>()
  const neededEventIds = new Set<string>()
  for (const row of linkRows ?? []) {
    const list = alertIdsByInc.get(row.incident_id) ?? []
    list.push(row.alert_id)
    alertIdsByInc.set(row.incident_id, list)
    for (const eid of alertById.get(row.alert_id)?.eventIds ?? []) neededEventIds.add(eid)
  }

  // Fetch only minimal timestamp metadata for linked events + session_revoked rows (no 1000-row SELECT * scan)
  const eventTsById = new Map<string, string>()
  const responseEvents: Array<{ id: string; user: string; eventType: string }> = []
  const incUsers = [...new Set((incRows ?? []).map((r) => r.username))]
  const [linkedEvRes, respEvRes] = await Promise.all([
    neededEventIds.size > 0
      ? client.from("log_events").select("id, ts").eq("org", org).in("id", [...neededEventIds])
      : Promise.resolve({ data: [] as Array<{ id: string; ts: string }>, error: null }),
    incUsers.length > 0
      ? client
          .from("log_events")
          .select("id, ts, username, event_type")
          .eq("org", org)
          .eq("is_active", true)
          .eq("event_type", "session_revoked")
          .in("username", incUsers)
      : Promise.resolve({ data: [] as Array<{ id: string; ts: string; username: string; event_type: string }>, error: null }),
  ])
  if (linkedEvRes.error) throw linkedEvRes.error
  if (respEvRes.error) throw respEvRes.error
  for (const e of linkedEvRes.data ?? []) eventTsById.set(e.id, e.ts)
  for (const e of respEvRes.data ?? []) {
    eventTsById.set(e.id, e.ts)
    responseEvents.push({ id: e.id, user: e.username, eventType: e.event_type })
  }

  return (incRows ?? []).map((row) => {
    const alertIds = alertIdsByInc.get(row.id) ?? []
    const set = new Set<string>()
    for (const aid of alertIds) {
      for (const eid of alertById.get(aid)?.eventIds ?? []) set.add(eid)
    }
    for (const ev of responseEvents) {
      if (ev.user === row.username && ev.eventType === "session_revoked") set.add(ev.id)
    }
    const eventIds = [...set].sort((a, b) => (eventTsById.get(a) ?? "").localeCompare(eventTsById.get(b) ?? ""))
    return mapIncidentRow(row, alertIds, eventIds)
  })
}

export async function getIncidentDetail(
  client: TypedSupabaseClient,
  org: string,
  incidentId: string,
): Promise<IncidentDetailBundle | null> {
  const { data: incRow, error: incErr } = await client
    .from("incidents")
    .select("*")
    .eq("org", org)
    .eq("id", incidentId)
    .maybeSingle()
  if (incErr) throw incErr
  if (!incRow) return null

  const incMode: AppMode = incRow.mode === "live" ? "live" : "demo"

  const [
    { data: incAlertRows, error: iaErr },
    { data: findingRows, error: fErr },
    { data: actionRows, error: actErr },
    { data: auditRows, error: audErr },
    { data: verifyRows, error: verErr },
    allAlerts,
  ] = await Promise.all([
    client.from("incident_alerts").select("alert_id").eq("org", org).eq("incident_id", incidentId),
    client.from("findings").select("*").eq("org", org).eq("incident_id", incidentId).order("created_at", { ascending: true }),
    client.from("response_actions").select("*").eq("org", org).eq("incident_id", incidentId).order("requested_at", { ascending: true }),
    client.from("audit_log").select("*").eq("org", org).eq("incident_id", incidentId).order("ts", { ascending: true }).order("id", { ascending: true }),
    client.from("verification_runs").select("*").eq("org", org).eq("incident_id", incidentId).order("ran_at", { ascending: true }),
    listAlerts(client, org, incMode),
  ])

  if (iaErr) throw iaErr
  if (fErr) throw fErr
  if (actErr) throw actErr
  if (audErr) throw audErr
  if (verErr) throw verErr

  const alertIds = (incAlertRows ?? []).map((r) => r.alert_id)
  const alertById = new Map(allAlerts.map((a) => [a.id, a]))
  const alerts = alertIds.map((id) => alertById.get(id)).filter((a): a is Alert => Boolean(a))

  // Targeted lookup: fetch ONLY events referenced by this incident's alerts + active session_revoked rows
  const linkedEventIds = [...new Set(alerts.flatMap((a) => a.eventIds))]
  const [linkedEvRes, respEvRes] = await Promise.all([
    linkedEventIds.length > 0
      ? client
          .from("log_events")
          .select("*")
          .eq("org", org)
          .eq("is_active", true)
          .in("id", linkedEventIds)
      : Promise.resolve({ data: [], error: null }),
    client
      .from("log_events")
      .select("*")
      .eq("org", org)
      .eq("is_active", true)
      .eq("event_type", "session_revoked")
      .eq("username", incRow.username),
  ])
  if (linkedEvRes.error) throw linkedEvRes.error
  if (respEvRes.error) throw respEvRes.error

  const allEvents = [
    ...(linkedEvRes.data ?? []).map(mapLogEventRow),
    ...(respEvRes.data ?? []).map(mapLogEventRow),
  ]
  const eventById = new Map(allEvents.map((e) => [e.id, e]))
  const responseEvents = [...eventById.values()].filter((e) => e.eventType === "session_revoked")
  const eventIds = deriveIncidentEventIds(incRow.username, alertIds, alertById, eventById, responseEvents)
  const events = eventIds.map((id) => eventById.get(id)).filter((e): e is LogEvent => Boolean(e))

  let findings: Finding[]
  if ((findingRows ?? []).length > 0) {
    const findingIds = (findingRows ?? []).map((f) => f.id)
    const { data: feRows, error: feErr } = await client
      .from("finding_events")
      .select("finding_id, event_id")
      .eq("org", org)
      .in("finding_id", findingIds)
    if (feErr) throw feErr

    const feMap = new Map<string, string[]>()
    for (const fe of feRows ?? []) {
      const list = feMap.get(fe.finding_id) ?? []
      list.push(fe.event_id)
      feMap.set(fe.finding_id, list)
    }

    findings = (findingRows ?? []).map((f) => {
      const storedEventIds = feMap.get(f.id) ?? []
      const matchedAlert =
        alertById.get(f.id.replace(/^F-/, "ALR-")) ??
        alerts.find((a) => a.ruleId === f.rule_id && a.eventIds.some((id) => storedEventIds.includes(id))) ??
        alerts.find((a) => a.ruleId === f.rule_id)

      const hasLinkedEvents = storedEventIds.some((id) => eventById.has(id))
      const refreshedDescription = hasLinkedEvents
        ? buildFindings(
            [
              {
                id: matchedAlert?.id ?? f.id.replace(/^F-/, "ALR-"),
                ruleId: f.rule_id as Alert["ruleId"],
                ruleName: f.title,
                severity: f.severity as Alert["severity"],
                confidence: f.confidence,
                mitre: matchedAlert?.mitre ?? { id: "T1078", name: f.title },
                eventIds: storedEventIds,
                user: matchedAlert?.user ?? incRow.username,
                ip: matchedAlert?.ip ?? incRow.ips[0] ?? null,
                device: matchedAlert?.device ?? incRow.devices[0] ?? null,
                repo: matchedAlert?.repo,
                timestamp: matchedAlert?.timestamp ?? incRow.started_at,
              },
            ],
            eventById,
          )[0]?.description ?? f.description
        : f.description

      return {
        findingId: f.id,
        title: f.title,
        description: refreshedDescription,
        logEventIds: storedEventIds,
        severity: f.severity as Finding["severity"],
        confidence: f.confidence,
        ruleId: f.rule_id,
      }
    })
  } else {
    findings = buildFindings(alerts, eventById)
  }

  const verificationRuns: VerifyResult[] = (verifyRows ?? []).map((r) => ({
    incidentId: r.incident_id,
    scenario: r.scenario as VerifyResult["scenario"],
    outcome: r.outcome === "reopened" ? "Reopened" : "Resolved",
    eventIds: r.event_ids,
    offendingEventIds: r.offending_event_ids,
    at: new Date(r.ran_at).toISOString().replace(".000Z", "Z"),
  }))

  return {
    incident: mapIncidentRow(incRow, alertIds, eventIds),
    alerts,
    findings,
    events,
    actions: (actionRows ?? []).map(mapResponseActionRow),
    audit: (auditRows ?? []).map(mapAuditRow),
    verificationRuns,
    reopenedCount: incRow.reopened_count,
    containedAt: incRow.contained_at ? new Date(incRow.contained_at).toISOString().replace(".000Z", "Z") : null,
  }
}

export async function getContainments(
  client: TypedSupabaseClient,
  org: string,
  mode?: AppMode,
): Promise<Containment[]> {
  let query = client
    .from("incidents")
    .select("id, username, ips, devices, contained_at")
    .eq("org", org)
    .not("contained_at", "is", null)
  if (mode) query = query.eq("mode", mode)
  const { data, error } = await query
  if (error) throw error

  return (data ?? []).map((row) => {
    const baseline = BASELINES[row.username]
    return {
      incidentId: row.id,
      user: row.username,
      ips: row.ips.filter((ip) => ip !== SOAR_IP && !baseline?.ips.includes(ip)),
      devices: row.devices.filter((d) => !baseline?.devices.includes(d)),
      containedAt: new Date(row.contained_at!).toISOString().replace(".000Z", "Z"),
    }
  })
}

export async function upsertCorrelatedIncidents(
  client: TypedSupabaseClient,
  org: string,
  correlated: Incident[],
  alerts: Alert[],
  events: LogEvent[],
  initialStatuses: Map<string, IncidentStatus>,
  mode: AppMode = "demo",
): Promise<{ createdIncidentIds: string[] }> {
  if (correlated.length === 0) return { createdIncidentIds: [] }

  const { data: existingRows, error: exErr } = await client
    .from("incidents")
    .select("id, status, severity, contained_at, reopened_count, updated_at")
    .eq("org", org)
    .in(
      "id",
      correlated.map((i) => i.id),
    )
  if (exErr) throw exErr

  const existingById = new Map((existingRows ?? []).map((r) => [r.id, r]))
  const createdIncidentIds: string[] = []

  const incInserts: TablesInsert<"incidents">[] = correlated.map((inc) => {
    const existing = existingById.get(inc.id)
    if (!existing) {
      createdIncidentIds.push(inc.id)
      return {
        id: inc.id,
        org,
        title: inc.title,
        severity: inc.severity,
        confidence: inc.confidence,
        status: initialStatuses.get(inc.id) ?? inc.status,
        username: inc.user,
        ips: inc.ips,
        devices: inc.devices,
        started_at: inc.startedAt,
        updated_at: inc.updatedAt,
        reopened_count: 0,
        mode,
      }
    }
    const nextUpdatedAt = existing.updated_at > inc.updatedAt ? existing.updated_at : inc.updatedAt
    const nextSeverity = existing.status === "Reopened" && existing.severity === "Critical" ? "Critical" : inc.severity
    return {
      id: inc.id,
      org,
      title: inc.title,
      severity: nextSeverity,
      confidence: inc.confidence,
      status: existing.status,
      username: inc.user,
      ips: inc.ips,
      devices: inc.devices,
      started_at: inc.startedAt,
      updated_at: nextUpdatedAt,
      contained_at: existing.contained_at,
      reopened_count: existing.reopened_count,
      mode,
    }
  })

  const { error: incUpsertErr } = await client.from("incidents").upsert(incInserts, { onConflict: "org,id" })
  if (incUpsertErr) throw incUpsertErr

  const alertById = new Map(alerts.map((a) => [a.id, a]))
  const eventById = new Map(events.map((e) => [e.id, e]))

  const findingRows: TablesInsert<"findings">[] = []
  const feRows: TablesInsert<"finding_events">[] = []

  for (const inc of correlated) {
    const incAlerts = inc.alertIds.map((id) => alertById.get(id)).filter((a): a is Alert => Boolean(a))
    const built = buildFindings(incAlerts, eventById)
    for (const f of built) {
      findingRows.push({
        id: f.findingId,
        org,
        incident_id: inc.id,
        rule_id: f.ruleId,
        title: f.title,
        description: f.description,
        severity: f.severity,
        confidence: f.confidence,
      })
      for (const eid of f.logEventIds) {
        feRows.push({ finding_id: f.findingId, event_id: eid, org })
      }
    }
  }

  const iaRows: TablesInsert<"incident_alerts">[] = correlated.flatMap((inc) =>
    inc.alertIds.map((alertId) => ({ incident_id: inc.id, alert_id: alertId, org })),
  )
  const linkAndFindingOps: Array<PromiseLike<{ error: unknown }>> = []
  if (iaRows.length > 0) {
    linkAndFindingOps.push(client.from("incident_alerts").upsert(iaRows, { onConflict: "org,incident_id,alert_id" }))
  }
  if (findingRows.length > 0) {
    linkAndFindingOps.push(client.from("findings").upsert(findingRows, { onConflict: "org,id" }))
  }
  const lfResults = await Promise.all(linkAndFindingOps)
  for (const r of lfResults) {
    if (r.error) throw r.error
  }
  if (feRows.length > 0) {
    const { error: feErr } = await client.from("finding_events").upsert(feRows, { onConflict: "org,finding_id,event_id" })
    if (feErr) throw feErr
  }

  return { createdIncidentIds }
}

export type IncidentPatch = Partial<{
  status: IncidentStatus
  severity: Incident["severity"]
  confidence: number
  updated_at: string
  contained_at: string | null
  reopened_count: number
  ips: string[]
  devices: string[]
}>

export async function patchIncidentRow(
  client: TypedSupabaseClient,
  org: string,
  incidentId: string,
  patch: IncidentPatch,
) {
  const { data, error } = await client
    .from("incidents")
    .update(patch)
    .eq("org", org)
    .eq("id", incidentId)
    .select("*")
    .maybeSingle()
  if (error) throw error
  return data
}

export async function updateIncident(
  client: TypedSupabaseClient,
  org: string,
  incidentId: string,
  patch: IncidentPatch,
): Promise<Incident | null> {
  const data = await patchIncidentRow(client, org, incidentId, patch)
  if (!data) return null
  const detail = await getIncidentDetail(client, org, incidentId)
  return detail?.incident ?? null
}
