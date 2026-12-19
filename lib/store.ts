"use client"

import { create } from "zustand"
import { createJSONStorage, persist } from "zustand/middleware"
import { correlateAlerts, SEVERITY_RANK } from "./correlation"
import { addSeconds, BASELINES, buildFollowUpBatch, buildRevocationEvent, SEED_EVENTS, SOAR_IP } from "./data"
import { runDetection } from "./detection"
import { recommendAction } from "./report"
import type {
  Alert,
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

interface BaseState {
  streamedCount: number
  streaming: boolean
  speed: 1 | 3
  extraEvents: LogEvent[]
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

interface Actions {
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
}

export type DemoState = BaseState & DerivedState & Actions & { hydrated: boolean }

const EXECUTION_DELAY_MS = 1200

function initialBase(): BaseState {
  return {
    streamedCount: 0,
    streaming: false,
    speed: 1,
    extraEvents: [],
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

/** Advances the simulated clock past every known event so decisions always land after the evidence. */
function advanceClock(base: BaseState, events: LogEvent[], seconds: number): string {
  const maxEvent = events.reduce((m, e) => latest(m, e.timestamp), base.clock)
  return addSeconds(latest(base.clock, maxEvent), seconds)
}

function nextId(base: BaseState, prefix: string): [string, number] {
  const n = base.counter + 1
  return [`${prefix}-${String(n).padStart(3, "0")}`, n]
}

/**
 * Recomputes alerts and incidents from the current event set, then registers
 * newly correlated incidents (status + any recommended action) in the base state.
 */
function derive(input: BaseState): BaseState & DerivedState {
  const base: BaseState = { ...input, incidentStatus: { ...input.incidentStatus } }
  const events = [...SEED_EVENTS.slice(0, base.streamedCount), ...base.extraEvents]
  const eventById = Object.fromEntries(events.map((e) => [e.id, e]))
  const alerts = runDetection(events, BASELINES, base.containments)
  const alertById = Object.fromEntries(alerts.map((a) => [a.id, a]))
  const correlated = correlateAlerts(alerts, events)

  const newActions: ResponseAction[] = []
  const newAudit: AuditEntry[] = []

  const incidents = correlated.map((inc) => {
    if (!base.incidentStatus[inc.id]) {
      const incAlerts = inc.alertIds.map((id) => alertById[id])
      const rec = recommendAction(inc, incAlerts)
      const [auditId, n1] = nextId(base, "AUD")
      base.counter = n1
      newAudit.push({ id: auditId, at: inc.updatedAt, actor: SYSTEM, incidentId: inc.id, what: `Incident created: ${inc.title} (${inc.severity}, ${inc.confidence}% confidence)` })
      if (rec && SEVERITY_RANK[inc.severity] >= SEVERITY_RANK.High) {
        const [actionId, n2] = nextId(base, "ACT")
        base.counter = n2
        newActions.push({ id: actionId, incidentId: inc.id, type: rec.steps[0], steps: rec.steps, title: rec.title, reasoning: rec.reasoning, status: "Pending", decidedBy: null, decidedAt: null, createdAt: inc.updatedAt })
        const [auditId2, n3] = nextId(base, "AUD")
        base.counter = n3
        newAudit.push({ id: auditId2, at: inc.updatedAt, actor: SYSTEM, incidentId: inc.id, actionId, what: `Recommended action proposed: ${rec.title}` })
        base.incidentStatus[inc.id] = "Awaiting Approval"
      } else {
        base.incidentStatus[inc.id] = "Open"
      }
    }
    const extra = base.revocationEvents[inc.id] ?? []
    const eventIds = [...inc.eventIds, ...extra].sort((a, b) => (eventById[a]?.timestamp ?? "").localeCompare(eventById[b]?.timestamp ?? ""))
    const updatedAt = eventIds.reduce((m, id) => latest(m, eventById[id]?.timestamp ?? m), inc.updatedAt)
    return { ...inc, eventIds, updatedAt, status: base.incidentStatus[inc.id] }
  })

  const eventSeverity: Record<string, Severity> = {}
  for (const a of alerts) {
    for (const id of a.eventIds) {
      const current = eventSeverity[id]
      if (!current || SEVERITY_RANK[a.severity] > SEVERITY_RANK[current]) eventSeverity[id] = a.severity
    }
  }

  return {
    ...base,
    actions: newActions.length ? [...base.actions, ...newActions] : base.actions,
    audit: newAudit.length ? [...base.audit, ...newAudit] : base.audit,
    events,
    eventById,
    alerts,
    alertById,
    incidents,
    eventSeverity,
  }
}

function pickBase(s: DemoState): BaseState {
  return {
    streamedCount: s.streamedCount,
    streaming: s.streaming,
    speed: s.speed,
    extraEvents: s.extraEvents,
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

export const useDemo = create<DemoState>()(
  persist(
  (set, get) => {
  const update = (fn: (base: BaseState, state: DemoState) => BaseState) => {
    const state = get()
    set(derive(fn(pickBase(state), state)))
  }

  const execute = (actionId: string) => {
    update((base, state) => {
      const action = base.actions.find((a) => a.id === actionId)
      if (!action || action.status !== "Approved") return base
      const incident = state.incidents.find((i) => i.id === action.incidentId)
      if (!incident) return base
      const containedAt = advanceClock(base, state.events, 30)
      const run = base.containments.length + 1
      const scope = action.steps.includes("disable_account") ? "account_disabled+password_reset" : "all_sessions+ip_block"
      const revocation = buildRevocationEvent(`EVT-SR${run}`, incident.user, containedAt, scope)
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
        revocationEvents: { ...base.revocationEvents, [incident.id]: [...(base.revocationEvents[incident.id] ?? []), revocation.id] },
        incidentStatus: { ...base.incidentStatus, [incident.id]: "Contained" },
      }
      next = addAudit(next, { at: containedAt, actor: SYSTEM, incidentId: incident.id, actionId, what: `Executed (simulated): ${action.title}. Wrote ${revocation.id} session_revoked to the log.` })
      next = addAudit(next, { at: containedAt, actor: SYSTEM, incidentId: incident.id, what: "Incident status changed to Contained. Awaiting verification." })
      return next
    })
  }

  return {
    ...derive(initialBase()),
    hydrated: false,

    startStream: () => update((b) => (b.streamedCount >= SEED_EVENTS.length ? b : { ...b, streaming: true })),
    pauseStream: () => update((b) => ({ ...b, streaming: false })),
    setSpeed: (speed) => update((b) => ({ ...b, speed })),
    ingestAll: () => update((b) => ({ ...b, streamedCount: SEED_EVENTS.length, streaming: false })),
    tick: () =>
      update((b) => {
        const streamedCount = Math.min(SEED_EVENTS.length, b.streamedCount + 1)
        return { ...b, streamedCount, streaming: streamedCount < SEED_EVENTS.length && b.streaming }
      }),

    approve: (actionId) => {
      update((base, state) => {
        const action = base.actions.find((a) => a.id === actionId)
        if (!action || action.status !== "Pending") return base
        const flushed = { ...base, streamedCount: SEED_EVENTS.length, streaming: false }
        const decidedAt = advanceClock(flushed, [...SEED_EVENTS, ...state.extraEvents], 60)
        let next: BaseState = {
          ...flushed,
          clock: decidedAt,
          actions: base.actions.map((a) => (a.id === actionId ? { ...a, status: "Approved", decidedBy: ANALYST, decidedAt } : a)),
        }
        next = addAudit(next, { at: decidedAt, actor: ANALYST, incidentId: action.incidentId, actionId, what: `Approved simulated action: ${action.title}` })
        return next
      })
      setTimeout(() => execute(actionId), EXECUTION_DELAY_MS)
    },

    reject: (actionId) =>
      update((base, state) => {
        const action = base.actions.find((a) => a.id === actionId)
        if (!action || action.status !== "Pending") return base
        const decidedAt = advanceClock(base, state.events, 60)
        let next: BaseState = {
          ...base,
          clock: decidedAt,
          actions: base.actions.map((a) => (a.id === actionId ? { ...a, status: "Rejected", decidedBy: ANALYST, decidedAt } : a)),
          incidentStatus: { ...base.incidentStatus, [action.incidentId]: "Open" },
        }
        next = addAudit(next, { at: decidedAt, actor: ANALYST, incidentId: action.incidentId, actionId, what: `Rejected action: ${action.title}. Incident stays Open.` })
        return next
      }),

    propose: (incidentId) =>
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
          actions: [...base.actions, { id: actionId, incidentId, type: rec.steps[0], steps: rec.steps, title: rec.title, reasoning: rec.reasoning, status: "Pending", decidedBy: null, decidedAt: null, createdAt: at }],
          incidentStatus: { ...base.incidentStatus, [incidentId]: "Awaiting Approval" },
        }
        next = addAudit(next, { at, actor: ANALYST, incidentId, actionId, what: `Requested a new recommendation: ${rec.title}` })
        return next
      }),

    setScenario: (scenario) => update((b) => ({ ...b, scenario })),

    simulateFollowUp: (incidentId) => {
      update((base, state) => {
        if (base.incidentStatus[incidentId] !== "Contained") return base
        const run = base.followUpRuns + 1
        const start = advanceClock(base, state.events, 60)
        const batch = buildFollowUpBatch(base.scenario, run, start)
        const withBatch: BaseState = { ...base, followUpRuns: run, extraEvents: [...base.extraEvents, ...batch] }
        const probe = derive(withBatch)
        const batchIds = new Set(batch.map((e) => e.id))
        const offending = probe.alerts
          .filter((a) => a.ruleId === "R6")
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
          verifyResults: [...base.verifyResults, { incidentId, scenario: base.scenario, outcome, eventIds: batch.map((e) => e.id), offendingEventIds: offending, at }],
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
              actions: [...next.actions, { id: actionId, incidentId, type: rec.steps[0], steps: rec.steps, title: rec.title, reasoning: rec.reasoning, status: "Pending", decidedBy: null, decidedAt: null, createdAt: at }],
            }
            next = addAudit(next, { at, actor: SYSTEM, incidentId, actionId, what: `New recommended action proposed: ${rec.title}` })
          }
        }
        return next
      })
    },

    selectEvent: (id) => set({ selectedEventId: id }),

    reset: () => set(derive(initialBase())),

    resumeApproved: () => {
      for (const a of get().actions) {
        if (a.status === "Approved") setTimeout(() => execute(a.id), EXECUTION_DELAY_MS)
      }
    },
  }
  },
  {
    name: "triageiq-demo",
    version: 1,
    storage: createJSONStorage(() => sessionStorage),
    skipHydration: true,
    partialize: (s) => ({ ...pickBase(s), streaming: false, selectedEventId: null }),
    merge: (persisted, current) => ({ ...current, ...derive({ ...initialBase(), ...(persisted as Partial<BaseState>) }) }),
    onRehydrateStorage: () => (state) => {
      useDemo.setState({ hydrated: true })
      state?.resumeApproved()
    },
  },
  ),
)

export const TOTAL_SEED_EVENTS = SEED_EVENTS.length
