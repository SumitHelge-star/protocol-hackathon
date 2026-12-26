import { correlateAlerts, SEVERITY_RANK } from "@/lib/correlation"
import { addSeconds, BASELINES, buildFollowUpBatch, buildRevocationEvent, makeEvent } from "@/lib/data"
import { buildFollowUpGitHubBatch } from "@/lib/ingest/followup"
import { runDetection } from "@/lib/detection"
import { recommendAction } from "@/lib/report"
import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { Alert, AppMode, FollowUpScenario, Incident, LogEvent, ResponseAction, VerifyResult } from "@/lib/types"
import { listAlerts, upsertAlerts } from "./alerts"
import { createPendingAction, listActions, transitionActionStatus } from "./actions"
import { insertAuditEntry } from "./audit"
import { listActiveEvents, listBatchTemplates, upsertLogEvents } from "./events"
import { getContainments, getIncidentDetail, listIncidentsWithRelations, patchIncidentRow, updateIncident, upsertCorrelatedIncidents } from "./incidents"
import { mapIncidentRow } from "./mappers"
import { recordDecisionOutcome } from "./memory"
import { ruleSignatureFromAlerts } from "@/lib/personalization"

export class ServiceError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

function latestIso(a: string, b: string): string {
  return a > b ? a : b
}

function nextSimulatedTs(events: LogEvent[], floorIso: string | null, addSec: number): string {
  const maxEvent = events.reduce((m, e) => latestIso(m, e.timestamp), floorIso ?? "2026-12-19T08:00:00Z")
  const base = floorIso ? latestIso(floorIso, maxEvent) : maxEvent
  return addSeconds(base, addSec)
}

function nextActionId(existingActions: ResponseAction[], incidentId: string): string {
  const count = existingActions.length + 1
  const clean = incidentId.replace(/^(LIVE-)?INC-/, "$1")
  return `ACT-${clean}-${String(count).padStart(2, "0")}`
}

function prefixLiveAlert(alert: Alert): Alert {
  return {
    ...alert,
    id: alert.id.startsWith("LIVE-") ? alert.id : `LIVE-${alert.id}`,
  }
}

function prefixLiveIncident(inc: Incident): Incident {
  return {
    ...inc,
    id: inc.id.startsWith("LIVE-") ? inc.id : `LIVE-${inc.id}`,
  }
}

export async function runDetectionService(
  client: TypedSupabaseClient,
  org: string,
  options: { uptoTs?: string; mode?: AppMode } = {},
): Promise<{ alerts: Alert[]; totalEvents: number }> {
  const mode: AppMode = options.mode ?? "demo"
  const [{ events }, containments] = await Promise.all([
    listActiveEvents(client, org, { to: options.uptoTs, limit: 1000, mode }),
    getContainments(client, org, mode),
  ])

  const detected = runDetection(events, BASELINES, containments)
  const alerts = mode === "live" ? detected.map(prefixLiveAlert) : detected
  await upsertAlerts(client, org, alerts, mode)
  return { alerts, totalEvents: events.length }
}

export async function runCorrelationService(
  client: TypedSupabaseClient,
  org: string,
  options: { uptoTs?: string; mode?: AppMode } = {},
): Promise<{ incidents: Incident[]; alerts: Alert[]; actions: ResponseAction[] }> {
  const mode: AppMode = options.mode ?? "demo"
  const [{ events }, alerts, existingActions] = await Promise.all([
    listActiveEvents(client, org, { to: options.uptoTs, limit: 1000, mode }),
    listAlerts(client, org, mode),
    listActions(client, org, undefined, mode),
  ])

  const correlatedRaw = correlateAlerts(alerts, events)
  const correlated = mode === "live" ? correlatedRaw.map(prefixLiveIncident) : correlatedRaw
  const alertById = new Map(alerts.map((a) => [a.id, a]))
  const initialStatuses = new Map<string, Incident["status"]>()
  const pendingPlans: Array<{ incident: Incident; steps: ResponseAction["steps"]; title: string; reasoning: string }> = []

  for (const inc of correlated) {
    const incAlerts = inc.alertIds.map((id) => alertById.get(id)).filter((a): a is Alert => Boolean(a))
    const rec = recommendAction(inc, incAlerts, events)
    if (rec && SEVERITY_RANK[inc.severity] >= SEVERITY_RANK.High) {
      initialStatuses.set(inc.id, "Awaiting Approval")
      pendingPlans.push({ incident: inc, ...rec })
    } else {
      initialStatuses.set(inc.id, "Open")
    }
  }

  const { createdIncidentIds } = await upsertCorrelatedIncidents(client, org, correlated, alerts, events, initialStatuses, mode)
  const createdSet = new Set(createdIncidentIds)

  const runningActions = [...existingActions]
  for (const plan of pendingPlans) {
    if (!createdSet.has(plan.incident.id)) continue
    const alreadyHasPending = runningActions.some(
      (a) => a.incidentId === plan.incident.id && (a.status === "Pending" || a.status === "Approved"),
    )
    if (alreadyHasPending) continue

    const actionId = nextActionId(runningActions, plan.incident.id)
    const created = await createPendingAction(client, org, {
      id: actionId,
      incidentId: plan.incident.id,
      steps: plan.steps,
      target: plan.incident.user,
      title: plan.title,
      reason: plan.reasoning,
      requestedAt: plan.incident.updatedAt,
      mode,
    })
    runningActions.push(created)
  }

  const [incidents, actions] = await Promise.all([
    listIncidentsWithRelations(client, org, mode),
    listActions(client, org, undefined, mode),
  ])
  return { incidents, alerts, actions }
}

export async function approveActionService(
  client: TypedSupabaseClient,
  org: string,
  actionId: string,
  decidedBy: string,
): Promise<{ action: ResponseAction; incident: Incident; revocationEvent: LogEvent }> {
  const existing = await listActions(client, org)
  const target = existing.find((a) => a.id === actionId)
  if (!target) throw new ServiceError(`Action ${actionId} not found`, 404)
  if (target.status !== "Pending") {
    throw new ServiceError(`Action ${actionId} is ${target.status}; only Pending actions can be approved`, 409)
  }

  const incMode: AppMode = target.incidentId.startsWith("LIVE-") ? "live" : "demo"
  const modeActions = existing.filter((a) => (a.incidentId.startsWith("LIVE-") ? "live" : "demo") === incMode)

  const [{ events }, detail] = await Promise.all([
    listActiveEvents(client, org, { limit: 1000, mode: incMode }),
    getIncidentDetail(client, org, target.incidentId),
  ])
  if (!detail) throw new ServiceError(`Incident ${target.incidentId} not found`, 404)

  const decidedAt = nextSimulatedTs(events, target.createdAt, 60)
  const approved = await transitionActionStatus(client, org, actionId, "Pending", {
    status: "Approved",
    decided_by: decidedBy,
    decided_at: decidedAt,
  })
  if (!approved) {
    throw new ServiceError(`Action ${actionId} state changed concurrently`, 409)
  }

  const containedAt = nextSimulatedTs(events, decidedAt, 30)
  const runNum = modeActions.filter((a) => a.status === "Executed").length + 1
  const scope = target.steps.includes("disable_account")
    ? "account_disabled+password_reset"
    : target.steps.includes("rotate_credential")
      ? "github_access_revoked+credential_rotated"
      : "all_sessions+ip_block"
  const evtPrefix = incMode === "live" ? "LIVE-SR" : "EVT-SR"
  const revocationEvent = buildRevocationEvent(`${evtPrefix}${runNum}`, detail.incident.user, containedAt, scope)

  const isGitHubInc = detail.events.some((e) => e.source === "github")
  const revSourceKind = incMode === "live" ? (isGitHubInc ? "github" : "upload") : "synthetic"
  await upsertLogEvents(
    client,
    org,
    [revocationEvent],
    "response",
    true,
    revSourceKind,
  )

  const executed = await transitionActionStatus(client, org, actionId, "Approved", {
    status: "Executed",
    executed_at: containedAt,
  })
  if (!executed) {
    throw new ServiceError(`Action ${actionId} failed to transition from Approved to Executed`, 409)
  }

  const patchedIncidentRow = await patchIncidentRow(client, org, detail.incident.id, {
    status: "Contained",
    contained_at: containedAt,
    updated_at: containedAt,
  })
  if (!patchedIncidentRow) {
    throw new ServiceError(`Incident ${detail.incident.id} not found during containment update`, 404)
  }
  const updatedEventIds = detail.incident.eventIds.includes(revocationEvent.id)
    ? detail.incident.eventIds
    : [...detail.incident.eventIds, revocationEvent.id]
  const updatedIncident = mapIncidentRow(patchedIncidentRow, detail.incident.alertIds, updatedEventIds)

  await Promise.all([
    insertAuditEntry(client, org, {
      ts: containedAt,
      actor: "triageiq",
      action: "action_executed_simulated",
      entityType: "response_action",
      entityId: executed.id,
      incidentId: updatedIncident.id,
      actionId: executed.id,
      what: `Executed (simulated): ${executed.title}. Wrote ${revocationEvent.id} session_revoked to the log.`,
      extra: { revocation_event_id: revocationEvent.id, scope },
    }),
    recordDecisionOutcome(client, org, {
      incidentId: updatedIncident.id,
      ruleSignature: ruleSignatureFromAlerts(detail.alerts),
      severity: updatedIncident.severity,
      actionType: executed.steps[0] ?? "revoke_session",
      decision: "Approved",
      createdAt: decidedAt,
    }).catch(() => {
      // Non-fatal if personalization history insert fails
    }),
  ])

  return { action: executed, incident: updatedIncident, revocationEvent }
}

export async function rejectActionService(
  client: TypedSupabaseClient,
  org: string,
  actionId: string,
  decidedBy: string,
): Promise<{ action: ResponseAction; incident: Incident }> {
  const existing = await listActions(client, org)
  const target = existing.find((a) => a.id === actionId)
  if (!target) throw new ServiceError(`Action ${actionId} not found`, 404)
  if (target.status !== "Pending") {
    throw new ServiceError(`Action ${actionId} is ${target.status}; only Pending actions can be rejected`, 409)
  }

  const incMode: AppMode = target.incidentId.startsWith("LIVE-") ? "live" : "demo"
  const { events } = await listActiveEvents(client, org, { limit: 1000, mode: incMode })
  const decidedAt = nextSimulatedTs(events, target.createdAt, 60)

  const rejected = await transitionActionStatus(client, org, actionId, "Pending", {
    status: "Rejected",
    decided_by: decidedBy,
    decided_at: decidedAt,
  })
  if (!rejected) {
    throw new ServiceError(`Action ${actionId} state changed concurrently`, 409)
  }

  const updatedIncident = await updateIncident(client, org, target.incidentId, {
    status: "Open",
    updated_at: decidedAt,
  })
  if (!updatedIncident) {
    throw new ServiceError(`Incident ${target.incidentId} not found`, 404)
  }

  try {
    const detail = await getIncidentDetail(client, org, target.incidentId)
    if (detail) {
      await recordDecisionOutcome(client, org, {
        incidentId: target.incidentId,
        ruleSignature: ruleSignatureFromAlerts(detail.alerts),
        severity: updatedIncident.severity,
        actionType: rejected.steps[0] ?? "revoke_session",
        decision: "Rejected",
        createdAt: decidedAt,
      })
    }
  } catch {
    // Non-fatal personalization tracking
  }

  return { action: rejected, incident: updatedIncident }
}

export async function proposeActionService(
  client: TypedSupabaseClient,
  org: string,
  incidentId: string,
  actor: string,
): Promise<{ action: ResponseAction; incident: Incident }> {
  const incMode: AppMode = incidentId.startsWith("LIVE-") ? "live" : "demo"
  const [detail, existingActions, { events }] = await Promise.all([
    getIncidentDetail(client, org, incidentId),
    listActions(client, org, undefined, incMode),
    listActiveEvents(client, org, { limit: 1000, mode: incMode }),
  ])
  if (!detail) throw new ServiceError(`Incident ${incidentId} not found`, 404)
  if (detail.incident.status !== "Open" && detail.incident.status !== "Reopened") {
    throw new ServiceError(`Cannot propose action when incident is ${detail.incident.status}`, 409)
  }
  const hasPending = existingActions.some(
    (a) => a.incidentId === incidentId && (a.status === "Pending" || a.status === "Approved"),
  )
  if (hasPending) {
    throw new ServiceError(`Incident ${incidentId} already has an active pending/approved action`, 409)
  }

  const rec = recommendAction(detail.incident, detail.alerts, detail.events)
  if (!rec) {
    throw new ServiceError(`No containment recommended for incident ${incidentId}`, 409)
  }

  const at = nextSimulatedTs(events, detail.incident.updatedAt, 30)
  const action = await createPendingAction(client, org, {
    id: nextActionId(existingActions, incidentId),
    incidentId,
    steps: rec.steps,
    target: detail.incident.user,
    title: rec.title,
    reason: rec.reasoning,
    requestedAt: at,
    mode: incMode,
  })

  const updatedIncident = await updateIncident(client, org, incidentId, {
    status: "Awaiting Approval",
    updated_at: at,
  })
  if (!updatedIncident) throw new ServiceError(`Incident ${incidentId} not found`, 404)

  await insertAuditEntry(client, org, {
    ts: at,
    actor,
    action: "action_reproposed",
    entityType: "response_action",
    entityId: action.id,
    incidentId,
    actionId: action.id,
    what: `Requested a new recommendation: ${rec.title}`,
  })

  return { action, incident: updatedIncident }
}

const FOLLOWUP_OFFSETS_SEC = [60, 140, 215, 300]
const CLEAN_OFFSETS_SEC = [60, 150, 240, 330]

export async function verifyIncidentService(
  client: TypedSupabaseClient,
  org: string,
  incidentId: string,
  scenario: FollowUpScenario,
): Promise<{
  verificationRun: VerifyResult
  incident: Incident
  alerts: Alert[]
  newAction: ResponseAction | null
  events: LogEvent[]
}> {
  const detail = await getIncidentDetail(client, org, incidentId)
  if (!detail) throw new ServiceError(`Incident ${incidentId} not found`, 404)
  if (detail.incident.status !== "Contained") {
    throw new ServiceError(
      `Incident ${incidentId} must be Contained before verification (current status: ${detail.incident.status})`,
      409,
    )
  }

  const incMode: AppMode = incidentId.startsWith("LIVE-") ? "live" : "demo"
  const batchName = scenario === "clean" ? "followup_clean" : "followup_persistent"
  const [{ events: activeEvents }, { count: runCount, error: countErr }, existingActions, containments, demoTemplates] =
    await Promise.all([
      listActiveEvents(client, org, { limit: 1000, mode: incMode }),
      client.from("verification_runs").select("id", { count: "exact", head: true }).eq("org", org).eq("incident_id", incidentId),
      listActions(client, org, undefined, incMode),
      getContainments(client, org, incMode),
      incMode === "live" ? Promise.resolve([] as LogEvent[]) : listBatchTemplates(client, org, batchName),
    ])
  if (countErr) throw countErr

  const run = (runCount ?? 0) + 1
  const startIso = nextSimulatedTs(activeEvents, detail.containedAt ?? detail.incident.updatedAt, 60)
  const isGitHubInc = detail.events.some((e) => e.source === "github")

  let materializedBatch: LogEvent[]
  if (incMode === "live") {
    const postContain = detail.containedAt
      ? activeEvents.filter((e) => e.timestamp > detail.containedAt! && e.eventType !== "session_revoked")
      : []

    if (
      postContain.length > 0 &&
      (scenario === "clean" ||
        runDetection(activeEvents, BASELINES, containments).some(
          (a) => (a.ruleId === "R6" || a.ruleId === "G6") && a.eventIds.some((eid) => postContain.some((p) => p.id === eid)),
        ))
    ) {
      materializedBatch = postContain
    } else if (isGitHubInc) {
      const repoRef = detail.events.find((e) => e.source === "github")?.resource?.split(":")[0] ?? "owner/sandbox"
      materializedBatch = buildFollowUpGitHubBatch(scenario, run, startIso, detail.incident.user, repoRef)
      await upsertLogEvents(client, org, materializedBatch, "live", true, "github")
    } else {
      materializedBatch = buildFollowUpBatch(scenario, run, startIso).map((e, idx) => ({
        ...e,
        id: `LIVE-F${run}${String(idx + 1).padStart(2, "0")}`,
        user: detail.incident.user,
        sourceKind: "upload",
      }))
      await upsertLogEvents(client, org, materializedBatch, "live", true, "upload")
    }
  } else {
    const offsets = scenario === "clean" ? CLEAN_OFFSETS_SEC : FOLLOWUP_OFFSETS_SEC

    materializedBatch =
      demoTemplates.length > 0
        ? demoTemplates.map((tpl, idx) =>
            makeEvent({
              id: `EVT-F${run}${String(idx + 1).padStart(2, "0")}`,
              timestamp: addSeconds(startIso, offsets[idx] ?? (idx + 1) * 75),
              eventType: tpl.eventType,
              user: tpl.user,
              ip: tpl.ip,
              country: tpl.country,
              device: tpl.device,
              resource: tpl.resource,
              status: tpl.status,
              source: tpl.source,
            }),
          )
        : buildFollowUpBatch(scenario, run, startIso)

    await upsertLogEvents(client, org, materializedBatch, batchName, true, "synthetic")
  }

  const allActiveEvents = materializedBatch.every((m) => activeEvents.some((a) => a.id === m.id))
    ? activeEvents
    : [...activeEvents, ...materializedBatch]
  const detectedAlerts = runDetection(allActiveEvents, BASELINES, containments)
  const alerts = incMode === "live" ? detectedAlerts.map(prefixLiveAlert) : detectedAlerts
  await upsertAlerts(client, org, alerts, incMode)

  const batchIds = new Set(materializedBatch.map((e) => e.id))
  const r6Alerts = alerts.filter(
    (a) => (a.ruleId === "R6" || a.ruleId === "G6") && a.eventIds.some((eid) => batchIds.has(eid)),
  )
  const offendingEventIds = r6Alerts.flatMap((a) => a.eventIds).filter((eid) => batchIds.has(eid))
  const ranAt = materializedBatch[materializedBatch.length - 1]?.timestamp ?? startIso
  const outcome: VerifyResult["outcome"] = offendingEventIds.length > 0 ? "Reopened" : "Resolved"

  let newAction: ResponseAction | null = null
  let finalIncident: Incident
  let finalAlerts: Alert[]
  const eventById = new Map(allActiveEvents.map((e) => [e.id, e]))

  if (outcome === "Resolved") {
    const patchedRow = await patchIncidentRow(client, org, incidentId, {
      status: "Resolved",
      updated_at: ranAt,
    })
    if (!patchedRow) throw new ServiceError(`Incident ${incidentId} disappeared after verification`, 500)
    finalAlerts = detail.alerts
    finalIncident = mapIncidentRow(patchedRow, detail.incident.alertIds, detail.incident.eventIds)
  } else {
    const correlatedRaw = correlateAlerts(alerts, allActiveEvents)
    const correlated = incMode === "live" ? correlatedRaw.map(prefixLiveIncident) : correlatedRaw
    await upsertCorrelatedIncidents(
      client,
      org,
      correlated,
      alerts,
      allActiveEvents,
      new Map([[incidentId, "Reopened"]]),
      incMode,
    )

    const [patchedRow, { data: linkRows, error: linkErr }] = await Promise.all([
      patchIncidentRow(client, org, incidentId, {
        status: "Reopened",
        severity: "Critical",
        reopened_count: detail.reopenedCount + 1,
        updated_at: ranAt,
      }),
      client.from("incident_alerts").select("alert_id").eq("org", org).eq("incident_id", incidentId),
    ])
    if (linkErr) throw linkErr
    if (!patchedRow) throw new ServiceError(`Incident ${incidentId} disappeared after verification`, 500)
    const linkedAlertIds = (linkRows ?? []).map((r) => r.alert_id)
    const alertById = new Map(alerts.map((a) => [a.id, a]))
    const refreshedAlerts = linkedAlertIds.length
      ? linkedAlertIds.map((id) => alertById.get(id)).filter((a): a is Alert => Boolean(a))
      : alerts
    const eventIdSet = new Set<string>(detail.incident.eventIds)
    for (const a of refreshedAlerts) {
      for (const eid of a.eventIds) eventIdSet.add(eid)
    }
    const mergedEventIds = [...eventIdSet].sort((a, b) =>
      (eventById.get(a)?.timestamp ?? "").localeCompare(eventById.get(b)?.timestamp ?? ""),
    )
    const updated = mapIncidentRow(patchedRow, linkedAlertIds, mergedEventIds)
    finalIncident = updated
    finalAlerts = refreshedAlerts
    const rec = recommendAction(updated, refreshedAlerts, allActiveEvents)
    if (rec) {
      const hasPending = existingActions.some(
        (a) => a.incidentId === incidentId && (a.status === "Pending" || a.status === "Approved"),
      )
      if (!hasPending) {
        newAction = await createPendingAction(client, org, {
          id: nextActionId(existingActions, incidentId),
          incidentId,
          steps: rec.steps,
          target: updated.user,
          title: rec.title,
          reason: rec.reasoning,
          requestedAt: ranAt,
          mode: incMode,
        })
      }
    }
  }

  const runId = `VER-${incidentId.replace(/^(LIVE-)?INC-/, "$1")}-${String(run).padStart(2, "0")}`
  const [{ error: verInsertErr }] = await Promise.all([
    client.from("verification_runs").insert({
      id: runId,
      org,
      incident_id: incidentId,
      scenario,
      outcome: outcome === "Reopened" ? "reopened" : "resolved",
      r6_alert_id: r6Alerts[r6Alerts.length - 1]?.id ?? null,
      event_ids: materializedBatch.map((e) => e.id),
      offending_event_ids: offendingEventIds,
      ran_at: ranAt,
    }),
    insertAuditEntry(client, org, {
      ts: ranAt,
      actor: "triageiq",
      action: outcome === "Resolved" ? "verification_passed" : "verification_failed",
      entityType: "verification_run",
      entityId: runId,
      incidentId,
      what:
        outcome === "Resolved"
          ? `Verification passed on ${materializedBatch.length} follow-up events. R6 found no further suspicious activity. Incident Resolved.`
          : `Verification failed: R6 matched ${offendingEventIds.length} follow-up event(s) (${offendingEventIds.join(", ")}). Incident Reopened, severity Critical.`,
      extra: { scenario, outcome, offending_event_ids: offendingEventIds },
    }),
  ])
  if (verInsertErr) throw verInsertErr

  return {
    verificationRun: {
      incidentId,
      scenario,
      outcome,
      eventIds: materializedBatch.map((e) => e.id),
      offendingEventIds,
      at: ranAt,
    },
    incident: finalIncident,
    alerts: finalAlerts,
    newAction,
    events: materializedBatch,
  }
}
