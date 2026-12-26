"use client"

import { mutate } from "swr"
import { create } from "zustand"
import { createJSONStorage, persist } from "zustand/middleware"
import { correlateAlerts, SEVERITY_RANK } from "./correlation"
import { addSeconds, BASELINES, buildFollowUpBatch, buildRevocationEvent, SEED_EVENTS, SOAR_IP } from "./data"
import { getDemoSessionHeaders } from "./demo-session"
import { runDetection } from "./detection"
import { buildFollowUpGitHubBatch } from "./ingest/followup"
import { recommendAction } from "./report"
import type {
  Alert,
  AppMode,
  AuditEntry,
  Containment,
  FollowUpScenario,
  Incident,
  IncidentStatus,
  LogEvent,
  ResponseAction,
  Severity,
  VerifyResult,
} from "./types"

export const ANALYST = "analyst.oncall"
export const SYSTEM = "triageiq"

export type BackendMode = "checking" | "supabase" | "local"

export interface HttpError extends Error {
  status?: number
  localMode?: boolean
}

export function shouldFallbackToLocal(err: unknown): boolean {
  if (!err || typeof err !== "object") return false
  const e = err as HttpError
  if (e.localMode) return true
  if (e.status === undefined) return true // network / fetch failure
  return e.status === 503 || e.status >= 500
}

interface BaseState {
  appMode: AppMode
  maskPii: boolean
  maskPiiByMode: Record<AppMode, boolean>
  streamedCount: number
  streaming: boolean
  speed: 1 | 3
  extraEvents: LogEvent[]
  liveLocalEvents: LogEvent[]
  containments: Containment[]
  incidentStatus: Record<string, IncidentStatus>
  revocationEvents: Record<string, string[]>
  actions: ResponseAction[]
  audit: AuditEntry[]
  verifyResults: VerifyResult[]
  scenario: FollowUpScenario
  followUpRuns: number
  clock: string
  counter: number
  selectedEventId: string | null
}

interface DerivedState {
  events: LogEvent[]
  eventById: Record<string, LogEvent>
  alerts: Alert[]
  alertById: Record<string, Alert>
  incidents: Incident[]
  eventSeverity: Record<string, Severity>
}

interface RemotePayload {
  events: LogEvent[]
  alerts: Alert[]
  incidents: Incident[]
  actions: ResponseAction[]
  audit: AuditEntry[]
}

interface IncidentDetailCache {
  incident: Incident
  alerts: Alert[]
  findings?: unknown[]
  events: LogEvent[]
  actions: ResponseAction[]
  audit?: AuditEntry[]
  verificationRuns?: VerifyResult[]
}

type ScanCounts = { events: number; alerts: number }

interface Actions {
  setAppMode: (mode: AppMode) => void
  setMaskPii: (mask: boolean) => void
  addLiveLocalEvents: (events: LogEvent[]) => void
  detectLive: () => Promise<ScanCounts | null>
  startStream: () => void
  pauseStream: () => void
  setSpeed: (speed: 1 | 3) => void
  ingestAll: () => void
  tick: () => void
  approve: (actionId: string) => void
  reject: (actionId: string) => void
  propose: (incidentId: string) => void
  setScenario: (scenario: FollowUpScenario) => void
  simulateFollowUp: (incidentId: string) => void
  selectEvent: (id: string | null) => void
  reset: () => void
  resumeApproved: () => void
  setBackendMode: (mode: BackendMode, opts?: { notify?: boolean }) => void
  dismissFallbackNotice: () => void
  clearActionError: () => void
  syncFromRemote: (payload: RemotePayload) => void
  recordVerifyResult: (result: VerifyResult) => void
}

export type DemoState = BaseState &
  DerivedState &
  Actions & {
    hydrated: boolean
    backendMode: BackendMode
    lastBackendMode: BackendMode
    syncingRemote: boolean
    remoteSeedEvents: LogEvent[]
    busyActionId: string | null
    busyIncidentId: string | null
    fallbackNotice: string | null
    actionError: string | null
  }

const EXECUTION_DELAY_MS = 1200

function initialBase(): BaseState {
  return {
    appMode: "demo",
    maskPii: false,
    maskPiiByMode: { demo: false, live: true },
    streamedCount: 0,
    streaming: false,
    speed: 1,
    extraEvents: [],
    liveLocalEvents: [],
    containments: [],
    incidentStatus: {},
    revocationEvents: {},
    actions: [],
    audit: [],
    verifyResults: [],
    scenario: "clean",
    followUpRuns: 0,
    clock: SEED_EVENTS[0].timestamp,
    counter: 0,
    selectedEventId: null,
  }
}

function latest(a: string, b: string) {
  return a > b ? a : b
}

function advanceClock(base: BaseState, events: LogEvent[], seconds: number): string {
  const maxEvent = events.reduce((m, e) => latest(m, e.timestamp), base.clock)
  return addSeconds(latest(base.clock, maxEvent), seconds)
}

function nextId(base: BaseState, prefix: string): [string, number] {
  const n = base.counter + 1
  return [`${prefix}-${String(n).padStart(3, "0")}`, n]
}

function computeEventSeverity(alerts: Alert[]): Record<string, Severity> {
  const eventSeverity: Record<string, Severity> = {}
  for (const a of alerts) {
    for (const id of a.eventIds) {
      const current = eventSeverity[id]
      if (!current || SEVERITY_RANK[a.severity] > SEVERITY_RANK[current]) eventSeverity[id] = a.severity
    }
  }
  return eventSeverity
}

function derive(input: BaseState): BaseState & DerivedState {
  const base: BaseState = { ...input, incidentStatus: { ...input.incidentStatus } }
  const events =
    base.appMode === "live"
      ? [
          ...base.liveLocalEvents,
          ...base.extraEvents.filter((e) => e.sourceKind === "github" || e.sourceKind === "upload"),
        ]
      : [
          ...SEED_EVENTS.slice(0, base.streamedCount),
          ...base.extraEvents.filter((e) => !e.sourceKind || e.sourceKind === "synthetic"),
        ]
  const eventById = Object.fromEntries(events.map((e) => [e.id, e]))
  const alerts = runDetection(events, BASELINES, base.containments)
  const alertById = Object.fromEntries(alerts.map((a) => [a.id, a]))
  const correlatedRaw = correlateAlerts(alerts, events)
  const correlated =
    base.appMode === "live"
      ? correlatedRaw.map((inc) => ({ ...inc, id: inc.id.startsWith("LIVE-") ? inc.id : `LIVE-${inc.id}` }))
      : correlatedRaw

  const newActions: ResponseAction[] = []
  const newAudit: AuditEntry[] = []

  const incidents = correlated.map((inc) => {
    if (!base.incidentStatus[inc.id]) {
      const incAlerts = inc.alertIds.map((id) => alertById[id])
      const rec = recommendAction(inc, incAlerts)
      const [auditId, n1] = nextId(base, "AUD")
      base.counter = n1
      newAudit.push({
        id: auditId,
        at: inc.updatedAt,
        actor: SYSTEM,
        incidentId: inc.id,
        what: `Incident created: ${inc.title} (${inc.severity}, ${inc.confidence}% confidence)`,
      })
      if (rec && SEVERITY_RANK[inc.severity] >= SEVERITY_RANK.High) {
        const [actionId, n2] = nextId(base, "ACT")
        base.counter = n2
        newActions.push({
          id: actionId,
          incidentId: inc.id,
          type: rec.steps[0],
          steps: rec.steps,
          title: rec.title,
          reasoning: rec.reasoning,
          status: "Pending",
          decidedBy: null,
          decidedAt: null,
          createdAt: inc.updatedAt,
        })
        const [auditId2, n3] = nextId(base, "AUD")
        base.counter = n3
        newAudit.push({
          id: auditId2,
          at: inc.updatedAt,
          actor: SYSTEM,
          incidentId: inc.id,
          actionId,
          what: `Recommended action proposed: ${rec.title}`,
        })
        base.incidentStatus[inc.id] = "Awaiting Approval"
      } else {
        base.incidentStatus[inc.id] = "Open"
      }
    }
    const extra = base.revocationEvents[inc.id] ?? []
    const eventIds = [...inc.eventIds, ...extra].sort((a, b) =>
      (eventById[a]?.timestamp ?? "").localeCompare(eventById[b]?.timestamp ?? ""),
    )
    const updatedAt = eventIds.reduce((m, id) => latest(m, eventById[id]?.timestamp ?? m), inc.updatedAt)
    return { ...inc, eventIds, updatedAt, status: base.incidentStatus[inc.id] }
  })

  return {
    ...base,
    actions: newActions.length ? [...base.actions, ...newActions] : base.actions,
    audit: newAudit.length ? [...base.audit, ...newAudit] : base.audit,
    events,
    eventById,
    alerts,
    alertById,
    incidents,
    eventSeverity: computeEventSeverity(alerts),
  }
}

function pickBase(s: DemoState): BaseState {
  return {
    appMode: s.appMode,
    maskPii: s.maskPii,
    maskPiiByMode: s.maskPiiByMode,
    streamedCount: s.streamedCount,
    streaming: s.streaming,
    speed: s.speed,
    extraEvents: s.extraEvents,
    liveLocalEvents: s.liveLocalEvents,
    containments: s.containments,
    incidentStatus: s.incidentStatus,
    revocationEvents: s.revocationEvents,
    actions: s.actions,
    audit: s.audit,
    verifyResults: s.verifyResults,
    scenario: s.scenario,
    followUpRuns: s.followUpRuns,
    clock: s.clock,
    counter: s.counter,
    selectedEventId: s.selectedEventId,
  }
}

function addAudit(base: BaseState, entry: Omit<AuditEntry, "id">): BaseState {
  const [id, n] = nextId(base, "AUD")
  return { ...base, counter: n, audit: [...base.audit, { ...entry, id }] }
}

async function postJson<T>(url: string, body?: unknown): Promise<T> {
  const res = await fetch(url, {
    method: "POST",
    headers: getDemoSessionHeaders({ "Content-Type": "application/json" }),
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const err = new Error(typeof data?.error === "string" ? data.error : `Request failed (${res.status})`) as HttpError
    err.status = res.status
    err.localMode = Boolean(data?.localMode)
    throw err
  }
  return data as T
}

async function revalidateRemote(mode: AppMode) {
  const q = `mode=${mode}`
  await Promise.all([
    mutate(`/api/stats?${q}`),
    mutate(`/api/events?limit=1000&${q}`),
    mutate(`/api/incidents?${q}`),
    mutate(`/api/audit?${q}`),
    mutate("/api/ingest/sources"),
  ])
}

let detectInFlight = false
let pendingRemoteSync: { uptoTs?: string; mode: AppMode } | null = null
async function syncRemoteDetection(
  uptoTs?: string,
  mode: AppMode = "demo",
  onSyncChange?: (syncing: boolean) => void,
): Promise<{ ok: boolean; err?: unknown; counts?: ScanCounts }> {
  if (detectInFlight) {
    // Coalesce so a final full ingestAll() is never dropped behind an earlier partial tick
    pendingRemoteSync = { uptoTs, mode }
    return { ok: true }
  }
  detectInFlight = true
  onSyncChange?.(true)
  try {
    let next: { uptoTs?: string; mode: AppMode } | null = { uptoTs, mode }
    let counts: ScanCounts | undefined
    while (next) {
      const current = next
      pendingRemoteSync = null
      const result = await postJson<{ totalEvents: number; alerts: Alert[] }>(
        `/api/detect?mode=${current.mode}`,
        current.uptoTs ? { uptoTs: current.uptoTs, mode: current.mode } : { mode: current.mode },
      )
      if (current.mode === "live" && Number.isInteger(result.totalEvents) && Array.isArray(result.alerts)) {
        counts = { events: result.totalEvents, alerts: result.alerts.length }
      }
      await postJson(`/api/correlate?mode=${current.mode}`, current.uptoTs ? { uptoTs: current.uptoTs, mode: current.mode } : { mode: current.mode })
      await revalidateRemote(current.mode)
      next = pendingRemoteSync
    }
    return { ok: true, counts }
  } catch (err) {
    pendingRemoteSync = null
    return { ok: false, err }
  } finally {
    detectInFlight = false
    onSyncChange?.(false)
  }
}

function upsertById<T extends { id: string }>(items: T[], item: T): T[] {
  const idx = items.findIndex((x) => x.id === item.id)
  if (idx === -1) return [...items, item]
  const next = items.slice()
  next[idx] = item
  return next
}

function mergeById<T extends { id: string }>(items: T[], incoming: T[]): T[] {
  let next = items
  for (const item of incoming) {
    next = upsertById(next, item)
  }
  return next
}

function sortByTimestamp(events: LogEvent[]): LogEvent[] {
  return [...events].sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.id.localeCompare(b.id))
}

function isInitialSeedId(id: string): boolean {
  return /^EVT-\d{4}$/.test(id)
}

/**
 * Determines whether PII must be masked for a given entity.
 * Live entities are ALWAYS masked during hydration or when workspace mode is not "live",
 * preventing accidental exposure on refresh or direct navigation.
 */
export function resolveEffectiveMaskPii(
  state: {
    appMode: AppMode
    maskPii: boolean
    hydrated: boolean
    maskPiiByMode?: Record<AppMode, boolean>
  },
  isLiveEntity: boolean,
): boolean {
  if (!isLiveEntity) return state.maskPii
  if (!state.hydrated || state.appMode !== "live") return true
  return state.maskPiiByMode?.live ?? state.maskPii
}

function normalizeAppMode(value: unknown): AppMode {
  return value === "live" ? "live" : "demo"
}

function normalizeMaskPiiByMode(
  persisted: Partial<BaseState> | undefined,
  appMode: AppMode,
): Record<AppMode, boolean> {
  const raw = persisted?.maskPiiByMode
  const demo =
    typeof raw?.demo === "boolean"
      ? raw.demo
      : persisted?.appMode === "demo" && typeof persisted.maskPii === "boolean"
        ? persisted.maskPii
        : false
  const live =
    typeof raw?.live === "boolean"
      ? raw.live
      : appMode === "live" && typeof persisted?.maskPii === "boolean"
        ? persisted.maskPii
        : true
  return { demo, live }
}

let allowPersistWrite = false

function createHydrationSafeSessionStorage() {
  return createJSONStorage(() => ({
    getItem(name: string): string | null {
      if (typeof window === "undefined") return null
      try {
        return window.sessionStorage.getItem(name)
      } catch {
        return null
      }
    },
    setItem(name: string, value: string): void {
      if (!allowPersistWrite || typeof window === "undefined") return
      try {
        window.sessionStorage.setItem(name, value)
      } catch {
        // Storage unavailable; keep operating in memory
      }
    },
    removeItem(name: string): void {
      if (typeof window === "undefined") return
      try {
        window.sessionStorage.removeItem(name)
      } catch {
        // Ignore storage errors
      }
    },
  }))
}

export function mergePersistedDemoState(persisted: unknown, current: DemoState): DemoState {
  const persistedRaw = persisted as (Partial<BaseState> & { lastBackendMode?: BackendMode }) | undefined
  const { lastBackendMode, ...persistedBase } = persistedRaw ?? {}
  const appMode = normalizeAppMode(persistedBase.appMode)
  const maskPiiByMode = normalizeMaskPiiByMode(persistedBase, appMode)
  const maskPii = maskPiiByMode[appMode]
  const normalizedBase: Partial<BaseState> = {
    ...persistedBase,
    appMode,
    maskPiiByMode,
    maskPii,
  }
  if (lastBackendMode === "supabase") {
    // Do not run local derive() over a Supabase session (avoids phantom ACT-001 IDs before BackendSync responds)
    return {
      ...current,
      ...initialBase(),
      ...normalizedBase,
      lastBackendMode,
      events: [],
      eventById: {},
      alerts: [],
      alertById: {},
      incidents: [],
      actions: [],
      audit: [],
      eventSeverity: {},
    }
  }
  return {
    ...current,
    ...derive({ ...initialBase(), ...normalizedBase }),
    lastBackendMode: lastBackendMode ?? current.lastBackendMode,
  }
}

export const useDemo = create<DemoState>()(
  persist(
    (set, get) => {
      const update = (fn: (base: BaseState, state: DemoState) => BaseState) => {
        const state = get()
        set(derive(fn(pickBase(state), state)))
      }

      const fallbackToLocal = (action?: () => void, opts: { notify?: boolean } = { notify: true }) => {
        const wasSupabase = get().backendMode === "supabase"
        set({
          backendMode: "local",
          lastBackendMode: "local",
          syncingRemote: false,
          fallbackNotice: opts.notify !== false && wasSupabase ? "Switched to Local mode" : get().fallbackNotice,
        })
        action?.()
      }

      const executeLocal = (actionId: string) => {
        update((base, state) => {
          const action = base.actions.find((a) => a.id === actionId)
          if (!action || action.status !== "Approved") return base
          const incident = state.incidents.find((i) => i.id === action.incidentId)
          if (!incident) return base
          const containedAt = advanceClock(base, state.events, 30)
          const run = base.containments.length + 1
          const scope = action.steps.includes("disable_account")
            ? "account_disabled+password_reset"
            : action.steps.includes("rotate_credential")
              ? "github_access_revoked+credential_rotated"
              : "all_sessions+ip_block"
          const isLive = base.appMode === "live" || incident.id.startsWith("LIVE-")
          const revPrefix = isLive ? "LIVE-SR" : "EVT-SR"
          const isGitHubInc = state.events.some((e) => incident.eventIds.includes(e.id) && e.source === "github")
          const revocation = {
            ...buildRevocationEvent(`${revPrefix}${run}`, incident.user, containedAt, scope),
            sourceKind: isLive ? ((isGitHubInc ? "github" : "upload") as "github" | "upload") : ("synthetic" as const),
          }
          const baseline = BASELINES[incident.user]
          const containment: Containment = {
            incidentId: incident.id,
            user: incident.user,
            ips: incident.ips.filter((ip) => ip !== SOAR_IP && !baseline?.ips.includes(ip)),
            devices: incident.devices.filter((d) => !baseline?.devices.includes(d)),
            containedAt,
          }
          let next: BaseState = {
            ...base,
            clock: containedAt,
            actions: base.actions.map((a) => (a.id === actionId ? { ...a, status: "Executed" } : a)),
            extraEvents: [...base.extraEvents, revocation],
            containments: [...base.containments, containment],
            revocationEvents: {
              ...base.revocationEvents,
              [incident.id]: [...(base.revocationEvents[incident.id] ?? []), revocation.id],
            },
            incidentStatus: { ...base.incidentStatus, [incident.id]: "Contained" },
          }
          next = addAudit(next, {
            at: containedAt,
            actor: SYSTEM,
            incidentId: incident.id,
            actionId,
            what: `Executed (simulated): ${action.title}. Wrote ${revocation.id} session_revoked to the log.`,
          })
          next = addAudit(next, {
            at: containedAt,
            actor: SYSTEM,
            incidentId: incident.id,
            what: "Incident status changed to Contained. Awaiting verification.",
          })
          return next
        })
      }

      const approveLocal = (actionId: string) => {
        update((base, state) => {
          const action = base.actions.find((a) => a.id === actionId)
          if (!action || (action.status !== "Pending" && action.status !== "Approved")) return base
          const flushed =
            base.appMode === "demo" ? { ...base, streamedCount: SEED_EVENTS.length, streaming: false } : { ...base, streaming: false }
          const sourcePool = base.appMode === "demo" ? SEED_EVENTS : base.liveLocalEvents
          const decidedAt = advanceClock(flushed, [...sourcePool, ...state.extraEvents], 60)
          let next: BaseState = {
            ...flushed,
            clock: decidedAt,
            actions: base.actions.map((a) =>
              a.id === actionId ? { ...a, status: "Approved", decidedBy: ANALYST, decidedAt } : a,
            ),
          }
          if (action.status === "Pending") {
            next = addAudit(next, {
              at: decidedAt,
              actor: ANALYST,
              incidentId: action.incidentId,
              actionId,
              what: `Approved simulated action: ${action.title}`,
            })
          }
          return next
        })
        setTimeout(() => executeLocal(actionId), EXECUTION_DELAY_MS)
      }

      const rejectLocal = (actionId: string) => {
        update((base, state) => {
          const action = base.actions.find((a) => a.id === actionId)
          if (!action || action.status !== "Pending") return base
          const decidedAt = advanceClock(base, state.events, 60)
          let next: BaseState = {
            ...base,
            clock: decidedAt,
            actions: base.actions.map((a) =>
              a.id === actionId ? { ...a, status: "Rejected", decidedBy: ANALYST, decidedAt } : a,
            ),
            incidentStatus: { ...base.incidentStatus, [action.incidentId]: "Open" },
          }
          next = addAudit(next, {
            at: decidedAt,
            actor: ANALYST,
            incidentId: action.incidentId,
            actionId,
            what: `Rejected action: ${action.title}. Incident stays Open.`,
          })
          return next
        })
      }

      const proposeLocal = (incidentId: string) => {
        update((base, state) => {
          const incident = state.incidents.find((i) => i.id === incidentId)
          if (!incident) return base
          if (base.actions.some((a) => a.incidentId === incidentId && a.status === "Pending")) return base
          const rec = recommendAction(incident, incident.alertIds.map((id) => state.alertById[id]))
          if (!rec) return base
          const at = advanceClock(base, state.events, 30)
          const [actionId, n] = nextId(base, "ACT")
          let next: BaseState = {
            ...base,
            clock: at,
            counter: n,
            actions: [
              ...base.actions,
              {
                id: actionId,
                incidentId,
                type: rec.steps[0],
                steps: rec.steps,
                title: rec.title,
                reasoning: rec.reasoning,
                status: "Pending",
                decidedBy: null,
                decidedAt: null,
                createdAt: at,
              },
            ],
            incidentStatus: { ...base.incidentStatus, [incidentId]: "Awaiting Approval" },
          }
          next = addAudit(next, {
            at,
            actor: ANALYST,
            incidentId,
            actionId,
            what: `Requested a new recommendation: ${rec.title}`,
          })
          return next
        })
      }

      const simulateFollowUpLocal = (incidentId: string) => {
        update((base, state) => {
          if (base.incidentStatus[incidentId] !== "Contained") return base
          const run = base.followUpRuns + 1
          const start = advanceClock(base, state.events, 60)
          const inc = state.incidents.find((i) => i.id === incidentId)
          const isLive = base.appMode === "live" || incidentId.startsWith("LIVE-")
          const isGitHubInc = Boolean(inc && state.events.some((e) => inc.eventIds.includes(e.id) && e.source === "github"))
          const batch = isLive
            ? isGitHubInc
              ? buildFollowUpGitHubBatch(
                  base.scenario,
                  run,
                  start,
                  inc?.user ?? "unknown",
                  state.events.find((e) => e.source === "github")?.resource?.split(":")[0] ?? "owner/sandbox",
                )
              : buildFollowUpBatch(base.scenario, run, start).map((e, idx) => ({
                  ...e,
                  id: `LIVE-F${run}${String(idx + 1).padStart(2, "0")}`,
                  user: inc?.user ?? e.user,
                  sourceKind: "upload" as const,
                }))
            : buildFollowUpBatch(base.scenario, run, start)
          const withBatch: BaseState = { ...base, followUpRuns: run, extraEvents: [...base.extraEvents, ...batch] }
          const probe = derive(withBatch)
          const batchIds = new Set(batch.map((e) => e.id))
          const offending = probe.alerts
            .filter((a) => a.ruleId === "R6" || a.ruleId === "G6")
            .flatMap((a) => a.eventIds)
            .filter((id) => batchIds.has(id))
          const at = batch[batch.length - 1].timestamp
          const outcome = offending.length ? "Reopened" : "Resolved"
          let next: BaseState = {
            ...withBatch,
            counter: probe.counter,
            audit: probe.audit,
            actions: probe.actions,
            clock: at,
            incidentStatus: { ...probe.incidentStatus, [incidentId]: outcome },
            verifyResults: [
              ...base.verifyResults,
              { incidentId, scenario: base.scenario, outcome, eventIds: batch.map((e) => e.id), offendingEventIds: offending, at },
            ],
          }
          next = addAudit(next, {
            at,
            actor: SYSTEM,
            incidentId,
            what:
              outcome === "Resolved"
                ? `Verification passed on ${batch.length} follow-up events. R6 found no further suspicious activity. Incident Resolved.`
                : `Verification failed: R6 matched ${offending.length} follow-up event(s) (${offending.join(", ")}). Incident Reopened, severity Critical.`,
          })
          if (outcome === "Reopened") {
            const incident = probe.incidents.find((i) => i.id === incidentId)
            const rec = incident && recommendAction(incident, incident.alertIds.map((id) => probe.alertById[id]))
            if (rec) {
              const [actionId, n] = nextId(next, "ACT")
              next = {
                ...next,
                counter: n,
                actions: [
                  ...next.actions,
                  {
                    id: actionId,
                    incidentId,
                    type: rec.steps[0],
                    steps: rec.steps,
                    title: rec.title,
                    reasoning: rec.reasoning,
                    status: "Pending",
                    decidedBy: null,
                    decidedAt: null,
                    createdAt: at,
                  },
                ],
              }
              next = addAudit(next, {
                at,
                actor: SYSTEM,
                incidentId,
                actionId,
                what: `New recommended action proposed: ${rec.title}`,
              })
            }
          }
          return next
        })
      }

      return {
        ...derive(initialBase()),
        hydrated: false,
        backendMode: "checking",
        lastBackendMode: "checking",
        syncingRemote: false,
        remoteSeedEvents: [],
        busyActionId: null,
        busyIncidentId: null,
        fallbackNotice: null,
        actionError: null,

        setAppMode: (mode) => {
          const state = get()
          if (state.appMode === mode) return
          const nextMaskByMode: Record<AppMode, boolean> = {
            ...state.maskPiiByMode,
            [state.appMode]: state.maskPii,
          }
          const nextMask = nextMaskByMode[mode]
          allowPersistWrite = true
          if (state.backendMode !== "supabase") {
            update((b) => ({
              ...b,
              appMode: mode,
              maskPiiByMode: nextMaskByMode,
              maskPii: nextMask,
              streaming: false,
            }))
            set({ actionError: null, selectedEventId: null })
            return
          }
          set({
            appMode: mode,
            maskPiiByMode: nextMaskByMode,
            maskPii: nextMask,
            streaming: false,
            selectedEventId: null,
            actionError: null,
            remoteSeedEvents: [],
            events: [],
            eventById: {},
            alerts: [],
            alertById: {},
            incidents: [],
            actions: [],
            audit: [],
            eventSeverity: {},
          })
          void revalidateRemote(mode)
        },

        setMaskPii: (mask) => {
          allowPersistWrite = true
          set((s) => ({
            maskPii: mask,
            maskPiiByMode: { ...s.maskPiiByMode, [s.appMode]: mask },
          }))
        },

        addLiveLocalEvents: (incoming) => {
          allowPersistWrite = true
          update((b) => {
            const seen = new Set(b.liveLocalEvents.map((e) => e.id))
            const next = [...b.liveLocalEvents]
            for (const ev of incoming) {
              if (!seen.has(ev.id)) {
                seen.add(ev.id)
                next.push(ev)
              }
            }
            const nextMaskByMode: Record<AppMode, boolean> = {
              ...b.maskPiiByMode,
              [b.appMode]: b.maskPii,
            }
            const nextMask = b.appMode === "live" ? b.maskPii : nextMaskByMode.live
            return { ...b, appMode: "live", maskPiiByMode: nextMaskByMode, maskPii: nextMask, liveLocalEvents: next }
          })
        },

        detectLive: async () => {
          const state = get()
          if (state.backendMode !== "supabase") {
            update((b) => ({ ...b, appMode: "live" }))
            return { events: get().events.length, alerts: get().alerts.length }
          }
          const res = await syncRemoteDetection(undefined, "live", (syncingRemote) => set({ syncingRemote }))
          if (!res.ok && shouldFallbackToLocal(res.err)) {
            fallbackToLocal(() => update((b) => ({ ...b, appMode: "live" })))
          }
          return res.ok && res.counts ? res.counts : null
        },

        setBackendMode: (mode, opts) => {
          const state = get()
          const prev = state.backendMode
          const patch: Partial<DemoState> = {
            backendMode: mode,
            fallbackNotice:
              mode === "local" && prev === "supabase" && opts?.notify !== false
                ? "Switched to Local mode"
                : state.fallbackNotice,
          }
          if (mode === "supabase") {
            patch.lastBackendMode = "supabase"
          } else if (mode === "local") {
            patch.lastBackendMode = "local"
            patch.syncingRemote = false
            // If merge() deferred local derivation awaiting Supabase and Supabase is unreachable, derive locally now
            if (state.streamedCount > 0 && state.events.length === 0) {
              set({ ...derive(pickBase(state)), ...patch })
              return
            }
          }
          set(patch)
        },

        dismissFallbackNotice: () => set({ fallbackNotice: null }),
        clearActionError: () => set({ actionError: null }),

        syncFromRemote: ({ events, alerts, incidents, actions, audit }) => {
          const state = get()
          const isLive = state.appMode === "live"
          const seedEvents = isLive ? [] : events.filter((e) => isInitialSeedId(e.id))
          const extra = isLive ? events : events.filter((e) => !isInitialSeedId(e.id))
          const targetTotal = seedEvents.length || SEED_EVENTS.length
          const hasDerivedState = alerts.length > 0 || incidents.length > 0 || extra.length > 0
          const streamedCount = isLive
            ? 0
            : state.streaming || state.streamedCount > 0
              ? Math.min(state.streamedCount, targetTotal)
              : hasDerivedState
                ? targetTotal
                : 0
          const visibleEvents = isLive ? events : [...seedEvents.slice(0, streamedCount), ...extra]

          const incidentStatus: Record<string, IncidentStatus> = {}
          const containments: Containment[] = []
          const revocationEvents: Record<string, string[]> = {}
          const revEvents = extra.filter((e) => e.eventType === "session_revoked")

          for (const inc of incidents) {
            incidentStatus[inc.id] = inc.status
            const incRevIds = revEvents.filter((e) => e.user === inc.user).map((e) => e.id)
            if (incRevIds.length > 0) revocationEvents[inc.id] = incRevIds
            if (inc.status === "Contained" || inc.status === "Resolved" || inc.status === "Reopened") {
              const baseline = BASELINES[inc.user]
              const latestRev = revEvents.filter((e) => e.user === inc.user).slice(-1)[0]
              containments.push({
                incidentId: inc.id,
                user: inc.user,
                ips: inc.ips.filter((ip) => ip !== SOAR_IP && !baseline?.ips.includes(ip)),
                devices: inc.devices.filter((d) => !baseline?.devices.includes(d)),
                containedAt: latestRev?.timestamp ?? inc.updatedAt,
              })
            }
          }

          set({
            lastBackendMode: "supabase",
            remoteSeedEvents: seedEvents,
            streamedCount,
            extraEvents: extra,
            events: visibleEvents,
            eventById: Object.fromEntries(visibleEvents.map((e) => [e.id, e])),
            alerts,
            alertById: Object.fromEntries(alerts.map((a) => [a.id, a])),
            incidents,
            incidentStatus,
            containments,
            revocationEvents,
            actions,
            audit,
            followUpRuns: Math.max(state.followUpRuns, Math.floor(extra.filter((e) => e.id.startsWith("EVT-F")).length / 4)),
            counter: Math.max(state.counter, actions.length + audit.length + 1),
            eventSeverity: computeEventSeverity(alerts),
            hydrated: true,
          })
        },

        recordVerifyResult: (result) =>
          set((s) => ({
            verifyResults: [...s.verifyResults.filter((v) => v.at !== result.at || v.incidentId !== result.incidentId), result],
          })),

        startStream: () => {
          const state = get()
          const total = state.backendMode === "supabase" ? state.remoteSeedEvents.length || SEED_EVENTS.length : SEED_EVENTS.length
          if (state.streamedCount >= total) return
          set({ streaming: true })
        },

        pauseStream: () => {
          const state = get()
          set({ streaming: false })
          if (state.backendMode === "supabase" && state.streamedCount > 0) {
            const last = state.remoteSeedEvents[state.streamedCount - 1]
            void syncRemoteDetection(last?.timestamp, state.appMode, (syncingRemote) => set({ syncingRemote })).then((res) => {
              if (!res.ok && shouldFallbackToLocal(res.err)) fallbackToLocal()
            })
          }
        },

        setSpeed: (speed) => set({ speed }),

        ingestAll: () => {
          const state = get()
          if (state.appMode === "live") {
            void state.detectLive()
            return
          }
          if (state.backendMode !== "supabase") {
            update((b) => ({ ...b, streamedCount: SEED_EVENTS.length, streaming: false }))
            return
          }
          const seedEvents = state.remoteSeedEvents.length ? state.remoteSeedEvents : SEED_EVENTS
          const visible = [...seedEvents, ...state.extraEvents]
          set({
            streamedCount: seedEvents.length,
            streaming: false,
            syncingRemote: true,
            lastBackendMode: "supabase",
            events: visible,
            eventById: Object.fromEntries(visible.map((e) => [e.id, e])),
          })
          void syncRemoteDetection(undefined, "demo", (syncingRemote) => set({ syncingRemote })).then((res) => {
            if (!res.ok && shouldFallbackToLocal(res.err)) {
              fallbackToLocal(() => update((b) => ({ ...b, streamedCount: SEED_EVENTS.length, streaming: false })))
            }
          })
        },

        tick: () => {
          const state = get()
          if (state.appMode === "live") return
          if (state.backendMode !== "supabase") {
            update((b) => {
              const streamedCount = Math.min(SEED_EVENTS.length, b.streamedCount + 1)
              return { ...b, streamedCount, streaming: streamedCount < SEED_EVENTS.length && b.streaming }
            })
            return
          }
          const seedEvents = state.remoteSeedEvents.length ? state.remoteSeedEvents : SEED_EVENTS
          const nextCount = Math.min(seedEvents.length, state.streamedCount + 1)
          const stillStreaming = nextCount < seedEvents.length && state.streaming
          const visible = [...seedEvents.slice(0, nextCount), ...state.extraEvents]
          set({
            streamedCount: nextCount,
            streaming: stillStreaming,
            events: visible,
            eventById: Object.fromEntries(visible.map((e) => [e.id, e])),
          })
          if (nextCount === seedEvents.length || nextCount % 6 === 0) {
            const uptoTs = nextCount === seedEvents.length ? undefined : seedEvents[nextCount - 1]?.timestamp
            void syncRemoteDetection(uptoTs, "demo", (syncingRemote) => set({ syncingRemote })).then((res) => {
              if (!res.ok && shouldFallbackToLocal(res.err)) {
                fallbackToLocal(() => update((b) => ({ ...b, streamedCount: nextCount, streaming: stillStreaming })))
              }
            })
          }
        },

        approve: (actionId) => {
          const state = get()
          if (state.busyActionId === actionId) return
          if (state.backendMode !== "supabase") {
            approveLocal(actionId)
            return
          }
          const prevActions = state.actions
          const fallbackIncidentId = prevActions.find((a) => a.id === actionId)?.incidentId ?? ""
          set({
            busyActionId: actionId,
            actionError: null,
            streaming: false,
            actions: prevActions.map((a) =>
              a.id === actionId ? { ...a, status: "Approved", decidedBy: ANALYST } : a,
            ),
          })
          void postJson<{ action?: ResponseAction; incident?: Incident; revocationEvent?: LogEvent }>(
            `/api/actions/${actionId}/approve`,
            { decidedBy: ANALYST },
          )
            .then(async (res) => {
              const targetIncidentId = res?.incident?.id ?? fallbackIncidentId
              if (res?.action || res?.incident || res?.revocationEvent) {
                set((curr) => {
                  const nextActions = res.action ? upsertById(curr.actions, res.action) : curr.actions
                  const nextIncidents = res.incident ? upsertById(curr.incidents, res.incident) : curr.incidents
                  const nextStatus = res.incident
                    ? { ...curr.incidentStatus, [res.incident.id]: res.incident.status }
                    : curr.incidentStatus
                  const nextExtra = res.revocationEvent
                    ? upsertById(curr.extraEvents, res.revocationEvent)
                    : curr.extraEvents
                  const nextEvents = res.revocationEvent
                    ? sortByTimestamp(upsertById(curr.events, res.revocationEvent))
                    : curr.events
                  const nextRev =
                    res.revocationEvent && res.incident
                      ? {
                          ...curr.revocationEvents,
                          [res.incident.id]: [
                            ...new Set([...(curr.revocationEvents[res.incident.id] ?? []), res.revocationEvent.id]),
                          ],
                        }
                      : curr.revocationEvents
                  return {
                    actions: nextActions,
                    incidents: nextIncidents,
                    incidentStatus: nextStatus,
                    extraEvents: nextExtra,
                    events: nextEvents,
                    eventById: res.revocationEvent
                      ? { ...curr.eventById, [res.revocationEvent.id]: res.revocationEvent }
                      : curr.eventById,
                    revocationEvents: nextRev,
                  }
                })
                if (targetIncidentId) {
                  void mutate(
                    `/api/incidents/${targetIncidentId}`,
                    (current: IncidentDetailCache | null | undefined) => {
                      if (!current) return current
                      return {
                        ...current,
                        incident: res.incident ?? current.incident,
                        actions: res.action ? upsertById(current.actions, res.action) : current.actions,
                        events: res.revocationEvent
                          ? sortByTimestamp(upsertById(current.events, res.revocationEvent))
                          : current.events,
                      }
                    },
                    { revalidate: true },
                  )
                }
              } else if (targetIncidentId) {
                void mutate(`/api/incidents/${targetIncidentId}`)
              }
              await revalidateRemote(state.appMode)
            })
            .catch((err) => {
              if (shouldFallbackToLocal(err)) {
                fallbackToLocal(() => approveLocal(actionId))
              } else {
                set({
                  actions: prevActions,
                  actionError: err instanceof Error ? err.message : "Failed to approve action",
                })
                if (fallbackIncidentId) void mutate(`/api/incidents/${fallbackIncidentId}`)
                void revalidateRemote(state.appMode)
              }
            })
            .finally(() => set({ busyActionId: null }))
        },

        reject: (actionId) => {
          const state = get()
          if (state.busyActionId === actionId) return
          if (state.backendMode !== "supabase") {
            rejectLocal(actionId)
            return
          }
          const fallbackIncidentId = state.actions.find((a) => a.id === actionId)?.incidentId ?? ""
          set({ busyActionId: actionId, actionError: null })
          void postJson<{ action?: ResponseAction; incident?: Incident }>(
            `/api/actions/${actionId}/reject`,
            { decidedBy: ANALYST },
          )
            .then(async (res) => {
              const targetIncidentId = res?.incident?.id ?? fallbackIncidentId
              if (res?.action || res?.incident) {
                set((curr) => ({
                  actions: res.action ? upsertById(curr.actions, res.action) : curr.actions,
                  incidents: res.incident ? upsertById(curr.incidents, res.incident) : curr.incidents,
                  incidentStatus: res.incident
                    ? { ...curr.incidentStatus, [res.incident.id]: res.incident.status }
                    : curr.incidentStatus,
                }))
                if (targetIncidentId) {
                  void mutate(
                    `/api/incidents/${targetIncidentId}`,
                    (current: IncidentDetailCache | null | undefined) => {
                      if (!current) return current
                      return {
                        ...current,
                        incident: res.incident ?? current.incident,
                        actions: res.action ? upsertById(current.actions, res.action) : current.actions,
                      }
                    },
                    { revalidate: true },
                  )
                }
              } else if (targetIncidentId) {
                void mutate(`/api/incidents/${targetIncidentId}`)
              }
              await revalidateRemote(state.appMode)
            })
            .catch((err) => {
              if (shouldFallbackToLocal(err)) {
                fallbackToLocal(() => rejectLocal(actionId))
              } else {
                set({ actionError: err instanceof Error ? err.message : "Failed to reject action" })
                if (fallbackIncidentId) void mutate(`/api/incidents/${fallbackIncidentId}`)
                void revalidateRemote(state.appMode)
              }
            })
            .finally(() => set({ busyActionId: null }))
        },

        propose: (incidentId) => {
          const state = get()
          if (state.busyIncidentId === incidentId) return
          if (state.backendMode !== "supabase") {
            proposeLocal(incidentId)
            return
          }
          set({ busyIncidentId: incidentId, actionError: null })
          void postJson<{ action?: ResponseAction; incident?: Incident }>(
            `/api/incidents/${incidentId}/propose`,
            { actor: ANALYST },
          )
            .then(async (res) => {
              if (res?.action || res?.incident) {
                set((curr) => ({
                  actions: res.action ? upsertById(curr.actions, res.action) : curr.actions,
                  incidents: res.incident ? upsertById(curr.incidents, res.incident) : curr.incidents,
                  incidentStatus: res.incident
                    ? { ...curr.incidentStatus, [res.incident.id]: res.incident.status }
                    : curr.incidentStatus,
                }))
                void mutate(
                  `/api/incidents/${incidentId}`,
                  (current: IncidentDetailCache | null | undefined) => {
                    if (!current) return current
                    return {
                      ...current,
                      incident: res.incident ?? current.incident,
                      actions: res.action ? upsertById(current.actions, res.action) : current.actions,
                    }
                  },
                  { revalidate: true },
                )
              } else {
                void mutate(`/api/incidents/${incidentId}`)
              }
              await revalidateRemote(state.appMode)
            })
            .catch((err) => {
              if (shouldFallbackToLocal(err)) {
                fallbackToLocal(() => proposeLocal(incidentId))
              } else {
                set({ actionError: err instanceof Error ? err.message : "Failed to propose action" })
                void mutate(`/api/incidents/${incidentId}`)
              }
            })
            .finally(() => set({ busyIncidentId: null }))
        },

        setScenario: (scenario) => set({ scenario }),

        simulateFollowUp: (incidentId) => {
          const state = get()
          if (state.busyIncidentId === incidentId) return
          if (state.backendMode !== "supabase") {
            simulateFollowUpLocal(incidentId)
            return
          }
          set({ busyIncidentId: incidentId, actionError: null })
          void postJson<{
            verificationRun: VerifyResult
            incident?: Incident
            alerts?: Alert[]
            newAction?: ResponseAction | null
            events?: LogEvent[]
          }>(`/api/incidents/${incidentId}/verify`, {
            scenario: state.scenario,
          })
            .then(async (res) => {
              if (res?.verificationRun) get().recordVerifyResult(res.verificationRun)
              if (res?.incident || res?.alerts || res?.newAction || res?.events) {
                set((curr) => {
                  const nextIncidents = res.incident ? upsertById(curr.incidents, res.incident) : curr.incidents
                  const nextStatus = res.incident
                    ? { ...curr.incidentStatus, [res.incident.id]: res.incident.status }
                    : curr.incidentStatus
                  const nextAlerts = res.alerts?.length ? mergeById(curr.alerts, res.alerts) : curr.alerts
                  const nextActions = res.newAction ? upsertById(curr.actions, res.newAction) : curr.actions
                  const nextExtra = res.events?.length ? mergeById(curr.extraEvents, res.events) : curr.extraEvents
                  const nextEvents = res.events?.length
                    ? sortByTimestamp(mergeById(curr.events, res.events))
                    : curr.events
                  const nextEventById = res.events?.length
                    ? { ...curr.eventById, ...Object.fromEntries(res.events.map((e) => [e.id, e])) }
                    : curr.eventById
                  return {
                    incidents: nextIncidents,
                    incidentStatus: nextStatus,
                    alerts: nextAlerts,
                    alertById: Object.fromEntries(nextAlerts.map((a) => [a.id, a])),
                    actions: nextActions,
                    extraEvents: nextExtra,
                    events: nextEvents,
                    eventById: nextEventById,
                    eventSeverity: computeEventSeverity(nextAlerts),
                  }
                })
                void mutate(
                  `/api/incidents/${incidentId}`,
                  (current: IncidentDetailCache | null | undefined) => {
                    if (!current) return current
                    const nextActions = res.newAction ? upsertById(current.actions, res.newAction) : current.actions
                    const nextAlerts = res.alerts?.length ? mergeById(current.alerts, res.alerts) : current.alerts
                    const nextEvents = res.events?.length
                      ? sortByTimestamp(mergeById(current.events, res.events))
                      : current.events
                    const nextRuns = current.verificationRuns
                      ? [
                          ...current.verificationRuns.filter(
                            (v) => v.at !== res.verificationRun.at || v.incidentId !== res.verificationRun.incidentId,
                          ),
                          res.verificationRun,
                        ]
                      : [res.verificationRun]
                    return {
                      ...current,
                      incident: res.incident ?? current.incident,
                      alerts: nextAlerts,
                      actions: nextActions,
                      events: nextEvents,
                      verificationRuns: nextRuns,
                    }
                  },
                  { revalidate: true },
                )
              } else {
                void mutate(`/api/incidents/${incidentId}`)
              }
              await revalidateRemote(state.appMode)
            })
            .catch((err) => {
              if (shouldFallbackToLocal(err)) {
                fallbackToLocal(() => simulateFollowUpLocal(incidentId))
              } else {
                set({ actionError: err instanceof Error ? err.message : "Verification failed" })
                void mutate(`/api/incidents/${incidentId}`)
              }
            })
            .finally(() => set({ busyIncidentId: null }))
        },

        selectEvent: (id) => set({ selectedEventId: id }),

        reset: () => {
          const state = get()
          if (state.backendMode !== "supabase") {
            if (state.appMode === "live") {
              update((b) => ({
                ...b,
                liveLocalEvents: [],
                extraEvents: b.extraEvents.filter((e) => !e.sourceKind || e.sourceKind === "synthetic"),
                verifyResults: b.verifyResults.filter((v) => !v.incidentId.startsWith("LIVE-")),
                actionError: null,
              }))
              return
            }
            set({ ...derive(initialBase()), hydrated: true, actionError: null })
            return
          }
          set({
            streamedCount: 0,
            streaming: false,
            verifyResults: [],
            extraEvents: [],
            liveLocalEvents: [],
            containments: [],
            incidentStatus: {},
            revocationEvents: {},
            alerts: [],
            incidents: [],
            actions: [],
            audit: [],
            events: [],
            eventById: {},
            alertById: {},
            eventSeverity: {},
            actionError: null,
          })
          void postJson(`/api/demo/reset?mode=${state.appMode}`, { mode: state.appMode })
            .then(() => revalidateRemote(state.appMode))
            .catch((err) => {
              if (shouldFallbackToLocal(err)) {
                fallbackToLocal(() => {
                  const base = initialBase()
                  const preservedMode = state.appMode
                  const preservedMaskByMode = state.maskPiiByMode
                  set({
                    ...derive({
                      ...base,
                      appMode: preservedMode,
                      maskPiiByMode: preservedMaskByMode,
                      maskPii: preservedMaskByMode[preservedMode],
                    }),
                    hydrated: true,
                  })
                })
              } else {
                set({ actionError: err instanceof Error ? err.message : "Reset failed" })
              }
            })
        },

        resumeApproved: () => {
          if (get().backendMode === "supabase") return
          for (const a of get().actions) {
            if (a.status === "Approved") setTimeout(() => executeLocal(a.id), EXECUTION_DELAY_MS)
          }
        },
      }
    },
    {
      name: "triageiq-demo",
      version: 2,
      storage: createHydrationSafeSessionStorage(),
      skipHydration: true,
      partialize: (s) => ({
        ...pickBase(s),
        lastBackendMode: s.lastBackendMode,
        streaming: false,
        selectedEventId: null,
      }),
      merge: mergePersistedDemoState,
      onRehydrateStorage: () => (state) => {
        allowPersistWrite = true
        useDemo.setState({ hydrated: true })
        state?.resumeApproved()
      },
    },
  ),
)

export const TOTAL_SEED_EVENTS = SEED_EVENTS.length
