import type { Alert, Containment, LogEvent, MitreTechnique, RuleId, Severity, UserBaseline } from "./types"

export interface DetectionRule {
  id: RuleId
  name: string
  severity: Severity
  mitre: MitreTechnique
  baseConfidence: number
  logic: string
}

export const RULES: Record<RuleId, DetectionRule> = {
  R1: {
    id: "R1",
    name: "Brute Force Success",
    severity: "High",
    mitre: { id: "T1110", name: "Brute Force" },
    baseConfidence: 85,
    logic: ">= 5 login_failed for the same user from one IP within 10 min, then login_success from that IP. +5 confidence if the IP/country is new for the user.",
  },
  R2: {
    id: "R2",
    name: "Unusual Login Location/IP",
    severity: "Medium",
    mitre: { id: "T1078", name: "Valid Accounts" },
    baseConfidence: 70,
    logic: "login_success from a country or IP not in the user's baseline.",
  },
  R3: {
    id: "R3",
    name: "Sensitive File Access After Suspicious Login",
    severity: "High",
    mitre: { id: "T1005", name: "Data from Local System" },
    baseConfidence: 80,
    logic: "file_access on a payroll, hr or legal path within 30 min after R1 or R2 fired for the same user.",
  },
  R4: {
    id: "R4",
    name: "New MFA Device From Suspicious Session",
    severity: "High",
    mitre: { id: "T1098.005", name: "Device Registration" },
    baseConfidence: 85,
    logic: "mfa_device_registered from an IP flagged by R1 or R2.",
  },
  R5: {
    id: "R5",
    name: "Password Spraying",
    severity: "Medium",
    mitre: { id: "T1110.003", name: "Password Spraying" },
    baseConfidence: 75,
    logic: "One IP with login_failed across >= 3 distinct users within 10 min.",
  },
  R6: {
    id: "R6",
    name: "Persistence After Containment",
    severity: "Critical",
    mitre: { id: "T1078", name: "Valid Accounts" },
    baseConfidence: 95,
    logic: "Any login_success or file_access from an IP or device tied to a contained incident after the containment action.",
  },
  R7: {
    id: "R7",
    name: "Repeated Failed Logins (Below Threshold)",
    severity: "Low",
    mitre: { id: "T1110.001", name: "Password Guessing" },
    baseConfidence: 40,
    logic: "2-4 login_failed for a user from one IP within 10 min, then login_success. Auxiliary low-signal rule; never escalated on its own.",
  },
}

const TEN_MIN = 10 * 60 * 1000
const THIRTY_MIN = 30 * 60 * 1000
const SENSITIVE_PATH = /payroll|(^|\/)hr(\/|_|$)|legal/i

const ts = (iso: string) => new Date(iso).getTime()

function makeAlert(ruleId: RuleId, events: LogEvent[], anchor: LogEvent, confidence?: number): Alert {
  const rule = RULES[ruleId]
  return {
    id: `ALR-${ruleId}-${events[0].id.replace("EVT-", "")}`,
    ruleId,
    ruleName: rule.name,
    severity: rule.severity,
    confidence: confidence ?? rule.baseConfidence,
    mitre: rule.mitre,
    eventIds: events.map((e) => e.id),
    user: anchor.user,
    ip: anchor.ip,
    device: anchor.device,
    timestamp: anchor.timestamp,
  }
}

function isNewForUser(e: LogEvent, baseline?: UserBaseline): boolean {
  if (!baseline) return true
  return !baseline.ips.includes(e.ip) || !baseline.countries.includes(e.country)
}

function sortByTime(events: LogEvent[]): LogEvent[] {
  return [...events].sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.id.localeCompare(b.id))
}

function failuresBefore(events: LogEvent[], success: LogEvent): LogEvent[] {
  const end = ts(success.timestamp)
  return events.filter(
    (e) =>
      e.eventType === "login_failed" &&
      e.user === success.user &&
      e.ip === success.ip &&
      ts(e.timestamp) <= end &&
      end - ts(e.timestamp) <= TEN_MIN,
  )
}

export function detectBruteForceSuccess(events: LogEvent[], baselines: Record<string, UserBaseline>): Alert[] {
  return events
    .filter((e) => e.eventType === "login_success")
    .flatMap((success) => {
      const fails = failuresBefore(events, success)
      if (fails.length < 5) return []
      const confidence = RULES.R1.baseConfidence + (isNewForUser(success, baselines[success.user]) ? 5 : 0)
      return [makeAlert("R1", [...fails, success], success, confidence)]
    })
}

export function detectUnusualLogin(events: LogEvent[], baselines: Record<string, UserBaseline>): Alert[] {
  return events
    .filter((e) => e.eventType === "login_success" && isNewForUser(e, baselines[e.user]))
    .map((e) => makeAlert("R2", [e], e))
}

export function detectSensitiveFileAccess(events: LogEvent[], triggers: Alert[]): Alert[] {
  const triggerTimes = triggers
    .filter((a) => a.ruleId === "R1" || a.ruleId === "R2")
    .map((a) => ({ user: a.user, at: ts(a.timestamp) }))

  const groups = new Map<string, LogEvent[]>()
  for (const e of events) {
    if (e.eventType !== "file_access" || !e.resource || !SENSITIVE_PATH.test(e.resource)) continue
    const t = ts(e.timestamp)
    const anchor = triggerTimes
      .filter((tr) => tr.user === e.user && tr.at <= t && t - tr.at <= THIRTY_MIN)
      .sort((a, b) => b.at - a.at)[0]
    if (!anchor) continue
    const key = `${e.user}|${anchor.at}`
    groups.set(key, [...(groups.get(key) ?? []), e])
  }
  return [...groups.values()].map((group) => makeAlert("R3", group, group[group.length - 1]))
}

export function detectNewMfaDevice(events: LogEvent[], triggers: Alert[]): Alert[] {
  const flagged = triggers.filter((a) => a.ruleId === "R1" || a.ruleId === "R2")
  return events
    .filter(
      (e) =>
        e.eventType === "mfa_device_registered" &&
        flagged.some((a) => a.ip === e.ip && ts(a.timestamp) <= ts(e.timestamp)),
    )
    .map((e) => makeAlert("R4", [e], e))
}

export function detectPasswordSpraying(events: LogEvent[]): Alert[] {
  const failsByIp = new Map<string, LogEvent[]>()
  for (const e of events) {
    if (e.eventType !== "login_failed") continue
    failsByIp.set(e.ip, [...(failsByIp.get(e.ip) ?? []), e])
  }
  const alerts: Alert[] = []
  for (const fails of failsByIp.values()) {
    let i = 0
    while (i < fails.length) {
      const windowEnd = ts(fails[i].timestamp) + TEN_MIN
      const window = fails.filter((f, j) => j >= i && ts(f.timestamp) <= windowEnd)
      if (new Set(window.map((f) => f.user)).size >= 3) {
        alerts.push(makeAlert("R5", window, window[window.length - 1]))
        i += window.length
      } else {
        i++
      }
    }
  }
  return alerts
}

export function detectPersistenceAfterContainment(events: LogEvent[], containments: Containment[]): Alert[] {
  if (containments.length === 0) return []
  const groups = new Map<Containment, LogEvent[]>()
  for (const e of events) {
    if (e.eventType !== "login_success" && e.eventType !== "file_access") continue
    const t = ts(e.timestamp)
    const match = containments
      .filter((c) => ts(c.containedAt) < t && (c.ips.includes(e.ip) || c.devices.includes(e.device)))
      .sort((a, b) => ts(b.containedAt) - ts(a.containedAt))[0]
    if (!match) continue
    groups.set(match, [...(groups.get(match) ?? []), e])
  }
  return [...groups.values()].map((group) => makeAlert("R6", group, group[0]))
}

export function detectRepeatedFailures(events: LogEvent[]): Alert[] {
  return events
    .filter((e) => e.eventType === "login_success")
    .flatMap((success) => {
      const fails = failuresBefore(events, success)
      if (fails.length < 2 || fails.length >= 5) return []
      return [makeAlert("R7", [...fails, success], success)]
    })
}

/** Runs every rule over the event set. Pure: same input, same alerts. */
export function runDetection(
  events: LogEvent[],
  baselines: Record<string, UserBaseline>,
  containments: Containment[] = [],
): Alert[] {
  const sorted = sortByTime(events)
  const r1 = detectBruteForceSuccess(sorted, baselines)
  const r2 = detectUnusualLogin(sorted, baselines)
  const triggers = [...r1, ...r2]
  const r3 = detectSensitiveFileAccess(sorted, triggers)
  const r4 = detectNewMfaDevice(sorted, triggers)
  const r5 = detectPasswordSpraying(sorted)
  const r6 = detectPersistenceAfterContainment(sorted, containments)
  const r7 = detectRepeatedFailures(sorted)
  return [...r1, ...r2, ...r3, ...r4, ...r5, ...r6, ...r7].sort(
    (a, b) => a.timestamp.localeCompare(b.timestamp) || a.ruleId.localeCompare(b.ruleId),
  )
}
