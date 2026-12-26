import type {
  Alert,
  Containment,
  EventType,
  LogEvent,
  MitreTechnique,
  RuleId,
  Severity,
  UserBaseline,
} from "./types"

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
  G1: {
    id: "G1",
    name: "Force Push to Default Branch",
    severity: "High",
    mitre: { id: "T1195.002", name: "Compromise Software Supply Chain" },
    baseConfidence: 90,
    logic: "git_push with forced=true targeting the repository's default branch (e.g. main/master).",
  },
  G2: {
    id: "G2",
    name: "Branch/Tag Deletion Burst",
    severity: "High",
    mitre: { id: "T1070", name: "Indicator Removal" },
    baseConfidence: 80,
    logic: ">= 3 git_ref_deleted events by one actor within 10 min (Medium at 3-4, High at 5+).",
  },
  G3: {
    id: "G3",
    name: "Privileged Repo Change Followed by Push",
    severity: "High",
    mitre: { id: "T1098", name: "Account Manipulation" },
    baseConfidence: 85,
    logic: "collaborator_added or repo_made_public followed within 30 min by git_push on the same repository.",
  },
  G4: {
    id: "G4",
    name: "Secret-Like Pattern in Commit Diff",
    severity: "Critical",
    mitre: { id: "T1552.001", name: "Credentials in Files" },
    baseConfidence: 95,
    logic: "Conservative secret pattern matched in pushed commit diff (AWS key, GitHub token prefix, PEM private key). Only redacted preview stored.",
  },
  G5: {
    id: "G5",
    name: "Unusual Direct Push to Default Branch",
    severity: "Medium",
    mitre: { id: "T1078", name: "Valid Accounts" },
    baseConfidence: 70,
    logic: "After >= 3 baseline pushes in the repo, a first-time actor pushes directly to the default branch or a push lands outside baseline UTC hours.",
  },
  G6: {
    id: "G6",
    name: "GitHub Persistence After Containment",
    severity: "Critical",
    mitre: { id: "T1078", name: "Valid Accounts" },
    baseConfidence: 95,
    logic: "A contained actor performs another git_push, deletion, collaborator change, or repo visibility change after containment.",
  },
}

export const G5_MIN_HISTORY_PUSHES = 3

const TEN_MIN = 10 * 60 * 1000
const THIRTY_MIN = 30 * 60 * 1000
const SENSITIVE_PATH = /payroll|(^|\/)hr(\/|_|$)|legal/i
const GITHUB_EVENT_TYPES = new Set<EventType>([
  "git_push",
  "git_ref_deleted",
  "git_ref_created",
  "collaborator_added",
  "repo_made_public",
  "github_other",
])

const ts = (iso: string) => new Date(iso).getTime()

function alertIdSuffix(eventId: string): string {
  return eventId.replace(/^EVT-/, "")
}

export function extractGitHubContext(e: LogEvent): {
  repo: string
  ref?: string
  defaultBranch?: string
  forced: boolean
  secretCount: number
} {
  const payload = e.rawPayload && typeof e.rawPayload === "object" ? e.rawPayload : {}
  const meta = e.metadata ?? {}

  let repo = typeof meta.repo === "string" ? meta.repo : typeof payload.repo === "string" ? payload.repo : ""
  let ref = typeof meta.ref === "string" ? meta.ref : typeof payload.ref === "string" ? payload.ref : undefined

  if (!repo && e.resource) {
    const atIdx = e.resource.indexOf("@")
    if (atIdx > 0) {
      repo = e.resource.slice(0, atIdx)
      if (!ref) ref = e.resource.slice(atIdx + 1)
    } else {
      repo = e.resource
    }
  }

  const defaultBranch =
    typeof meta.defaultBranch === "string"
      ? meta.defaultBranch
      : typeof payload.defaultBranch === "string"
        ? payload.defaultBranch
        : undefined
  const forced = Boolean(meta.forced ?? payload.forced ?? /\bforced=true\b/i.test(e.status))
  const secretFindings = Array.isArray(meta.secretFindings)
    ? meta.secretFindings
    : Array.isArray(payload.secretFindings)
      ? payload.secretFindings
      : []

  return { repo, ref, defaultBranch, forced, secretCount: secretFindings.length }
}

function isDefaultBranchRef(ref: string | undefined, defaultBranch: string | undefined): boolean {
  if (!ref) return false
  const cleanRef = ref.replace(/^refs\/heads\//, "")
  if (defaultBranch) {
    return cleanRef === defaultBranch.replace(/^refs\/heads\//, "")
  }
  return cleanRef === "main" || cleanRef === "master"
}

function makeAlert(
  ruleId: RuleId,
  events: LogEvent[],
  anchor: LogEvent,
  overrides: { confidence?: number; severity?: Severity; repo?: string } = {},
): Alert {
  const rule = RULES[ruleId]
  return {
    id: `ALR-${ruleId}-${alertIdSuffix(events[0].id)}`,
    ruleId,
    ruleName: rule.name,
    severity: overrides.severity ?? rule.severity,
    confidence: overrides.confidence ?? rule.baseConfidence,
    mitre: rule.mitre,
    eventIds: events.map((e) => e.id),
    user: anchor.user,
    ip: anchor.ip,
    device: anchor.device,
    repo: overrides.repo,
    timestamp: anchor.timestamp,
  }
}

function isNewForUser(e: LogEvent, baseline?: UserBaseline): boolean {
  if (!e.ip && !e.country) return false
  if (!baseline) return true
  const ipUnknown = Boolean(e.ip) && !baseline.ips.includes(e.ip!)
  const countryUnknown = Boolean(e.country) && !baseline.countries.includes(e.country!)
  return ipUnknown || countryUnknown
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
      Boolean(e.ip) &&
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
      return [makeAlert("R1", [...fails, success], success, { confidence })]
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
        Boolean(e.ip) &&
        flagged.some((a) => Boolean(a.ip) && a.ip === e.ip && ts(a.timestamp) <= ts(e.timestamp)),
    )
    .map((e) => makeAlert("R4", [e], e))
}

export function detectPasswordSpraying(events: LogEvent[]): Alert[] {
  const failsByIp = new Map<string, LogEvent[]>()
  for (const e of events) {
    if (e.eventType !== "login_failed" || !e.ip) continue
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
      .filter(
        (c) =>
          ts(c.containedAt) < t &&
          ((Boolean(e.ip) && c.ips.includes(e.ip!)) || (Boolean(e.device) && c.devices.includes(e.device!))),
      )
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

export function detectGitHubForcePushDefault(events: LogEvent[]): Alert[] {
  return events
    .filter((e) => e.eventType === "git_push")
    .flatMap((e) => {
      const ctx = extractGitHubContext(e)
      if (!ctx.forced || !isDefaultBranchRef(ctx.ref, ctx.defaultBranch)) return []
      return [makeAlert("G1", [e], e, { repo: ctx.repo })]
    })
}

export function detectGitHubDeletionBurst(events: LogEvent[]): Alert[] {
  const byActor = new Map<string, LogEvent[]>()
  for (const e of events) {
    if (e.eventType !== "git_ref_deleted") continue
    byActor.set(e.user, [...(byActor.get(e.user) ?? []), e])
  }
  const alerts: Alert[] = []
  for (const deletions of byActor.values()) {
    let i = 0
    while (i < deletions.length) {
      const windowEnd = ts(deletions[i].timestamp) + TEN_MIN
      const window = deletions.filter((d, j) => j >= i && ts(d.timestamp) <= windowEnd)
      if (window.length >= 3) {
        const anchor = window[window.length - 1]
        const ctx = extractGitHubContext(anchor)
        const severity: Severity = window.length >= 5 ? "High" : "Medium"
        const confidence = window.length >= 5 ? 85 : 75
        alerts.push(makeAlert("G2", window, anchor, { severity, confidence, repo: ctx.repo }))
        i += window.length
      } else {
        i++
      }
    }
  }
  return alerts
}

export function detectGitHubExposureThenPush(events: LogEvent[]): Alert[] {
  const alerts: Alert[] = []
  const exposures = events.filter(
    (e) => e.eventType === "collaborator_added" || e.eventType === "repo_made_public",
  )
  const pushes = events.filter((e) => e.eventType === "git_push")

  for (const exp of exposures) {
    const expCtx = extractGitHubContext(exp)
    if (!expCtx.repo) continue
    const expTime = ts(exp.timestamp)
    const matchingPushes = pushes.filter((p) => {
      const pCtx = extractGitHubContext(p)
      const pt = ts(p.timestamp)
      return pCtx.repo === expCtx.repo && pt >= expTime && pt - expTime <= THIRTY_MIN
    })
    if (matchingPushes.length > 0) {
      const lastPush = matchingPushes[matchingPushes.length - 1]
      alerts.push(
        makeAlert("G3", [exp, ...matchingPushes], lastPush, {
          repo: expCtx.repo,
          confidence: exp.eventType === "repo_made_public" ? 90 : 85,
        }),
      )
    }
  }
  return alerts
}

export function detectGitHubSecretExposure(events: LogEvent[]): Alert[] {
  return events
    .filter((e) => e.eventType === "git_push")
    .flatMap((e) => {
      const ctx = extractGitHubContext(e)
      if (ctx.secretCount === 0) return []
      return [makeAlert("G4", [e], e, { repo: ctx.repo })]
    })
}

export function detectGitHubUnusualPush(events: LogEvent[]): Alert[] {
  const pushesByRepo = new Map<string, LogEvent[]>()
  for (const e of events) {
    if (e.eventType !== "git_push") continue
    const ctx = extractGitHubContext(e)
    if (!ctx.repo) continue
    pushesByRepo.set(ctx.repo, [...(pushesByRepo.get(ctx.repo) ?? []), e])
  }

  const alerts: Alert[] = []
  for (const [repo, pushes] of pushesByRepo.entries()) {
    const seenActors = new Set<string>()
    const seenHours: number[] = []

    for (let idx = 0; idx < pushes.length; idx++) {
      const e = pushes[idx]
      const ctx = extractGitHubContext(e)
      const hour = new Date(e.timestamp).getUTCHours()

      if (idx >= G5_MIN_HISTORY_PUSHES) {
        const isFirstTimeDefaultPush = !seenActors.has(e.user) && isDefaultBranchRef(ctx.ref, ctx.defaultBranch)
        const minHour = Math.min(...seenHours)
        const maxHour = Math.max(...seenHours)
        const isOffHours = seenHours.length >= 5 && (hour < minHour - 2 || hour > maxHour + 2)

        if (isFirstTimeDefaultPush || isOffHours) {
          alerts.push(makeAlert("G5", [e], e, { repo }))
        }
      }

      seenActors.add(e.user)
      seenHours.push(hour)
    }
  }
  return alerts
}

export function detectGitHubPersistenceAfterContainment(events: LogEvent[], containments: Containment[]): Alert[] {
  if (containments.length === 0) return []
  const tracked = new Set<EventType>(["git_push", "git_ref_deleted", "collaborator_added", "repo_made_public"])
  const groups = new Map<Containment, LogEvent[]>()

  for (const e of events) {
    if (!tracked.has(e.eventType)) continue
    const t = ts(e.timestamp)
    const ctx = extractGitHubContext(e)
    const match = containments
      .filter((c) => {
        if (ts(c.containedAt) >= t) return false
        const actorMatch = c.actors?.includes(e.user) || c.user === e.user
        const repoMatch = !c.repos?.length || (Boolean(ctx.repo) && c.repos.includes(ctx.repo))
        return actorMatch && repoMatch
      })
      .sort((a, b) => ts(b.containedAt) - ts(a.containedAt))[0]
    if (!match) continue
    groups.set(match, [...(groups.get(match) ?? []), e])
  }

  return [...groups.values()].map((group) => {
    const firstCtx = extractGitHubContext(group[0])
    return makeAlert("G6", group, group[0], { repo: firstCtx.repo })
  })
}

/** Runs every rule over the event set. Pure: same input, same alerts. */
export function runDetection(
  events: LogEvent[],
  baselines: Record<string, UserBaseline>,
  containments: Containment[] = [],
): Alert[] {
  const sorted = sortByTime(events)
  const authEvents = sorted.filter((e) => !GITHUB_EVENT_TYPES.has(e.eventType) && e.source !== "github")
  const githubEvents = sorted.filter((e) => GITHUB_EVENT_TYPES.has(e.eventType) || e.source === "github")

  const r1 = detectBruteForceSuccess(authEvents, baselines)
  const r2 = detectUnusualLogin(authEvents, baselines)
  const triggers = [...r1, ...r2]
  const r3 = detectSensitiveFileAccess(authEvents, triggers)
  const r4 = detectNewMfaDevice(authEvents, triggers)
  const r5 = detectPasswordSpraying(authEvents)
  const r6 = detectPersistenceAfterContainment(authEvents, containments)
  const r7 = detectRepeatedFailures(authEvents)

  const g1 = detectGitHubForcePushDefault(githubEvents)
  const g2 = detectGitHubDeletionBurst(githubEvents)
  const g3 = detectGitHubExposureThenPush(githubEvents)
  const g4 = detectGitHubSecretExposure(githubEvents)
  const g5 = detectGitHubUnusualPush(githubEvents)
  const g6 = detectGitHubPersistenceAfterContainment(githubEvents, containments)

  return [...r1, ...r2, ...r3, ...r4, ...r5, ...r6, ...r7, ...g1, ...g2, ...g3, ...g4, ...g5, ...g6].sort(
    (a, b) => a.timestamp.localeCompare(b.timestamp) || a.ruleId.localeCompare(b.ruleId),
  )
}
