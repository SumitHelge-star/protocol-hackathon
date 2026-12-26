import { extractGitHubContext } from "./detection"
import type { Alert, Incident, LogEvent, Severity } from "./types"

export const SEVERITY_RANK: Record<Severity, number> = { Low: 1, Medium: 2, High: 3, Critical: 4 }
export const SEVERITY_ORDER: Severity[] = ["Critical", "High", "Medium", "Low"]

const SIXTY_MIN = 60 * 60 * 1000
const ts = (iso: string) => new Date(iso).getTime()

export function maxSeverity(severities: Severity[]): Severity {
  return severities.reduce<Severity>((max, s) => (SEVERITY_RANK[s] > SEVERITY_RANK[max] ? s : max), "Low")
}

/** Severity-weighted average of alert confidence, +10 when 3+ distinct rules fire. Capped at 99. */
export function incidentConfidence(alerts: Alert[]): number {
  if (alerts.length === 0) return 0
  const totalWeight = alerts.reduce((sum, a) => sum + SEVERITY_RANK[a.severity], 0)
  const weighted = alerts.reduce((sum, a) => sum + a.confidence * SEVERITY_RANK[a.severity], 0) / totalWeight
  const distinctRules = new Set(alerts.map((a) => a.ruleId)).size
  return Math.min(99, Math.round(weighted + (distinctRules >= 3 ? 10 : 0)))
}

function isGitHubAlert(alert: Alert): boolean {
  return alert.ruleId.startsWith("G")
}

export function incidentTitle(alerts: Alert[]): string {
  const rules = new Set(alerts.map((a) => a.ruleId))
  const first = alerts[0]
  const user = first.user
  const repo = alerts.find((a) => Boolean(a.repo))?.repo

  if (alerts.some(isGitHubAlert)) {
    const target = repo || user
    if (rules.has("G4")) return `Exposed Credential in Push: ${target}`
    if (rules.has("G1") || rules.has("G3") || rules.has("G6")) return `Suspicious Repository Activity: ${target}`
    if (rules.has("G2")) return `Branch/Tag Deletion Burst: ${target}`
    return `Unusual Repository Push: ${target}`
  }

  if (rules.has("R1") || rules.has("R3") || rules.has("R4") || rules.has("R6")) {
    return `Suspected Account Compromise: ${user}`
  }
  if (rules.has("R5")) return `Password Spraying from ${first.ip ?? user}`
  if (rules.has("R2")) return `Unusual Login Location: ${user}`
  return `Repeated Failed Logins: ${user}`
}

interface AlertGroup {
  isGitHub: boolean
  alerts: Alert[]
  users: Set<string>
  ips: Set<string>
  devices: Set<string>
  repos: Set<string>
  actorRepos: Set<string>
  lastAt: number
}

function alertActorRepoKey(alert: Alert): string {
  return `${alert.user}|${alert.repo ?? ""}`
}

function sharesEntity(group: AlertGroup, alert: Alert): boolean {
  const gh = isGitHubAlert(alert)
  if (group.isGitHub !== gh) return false
  if (gh) {
    return group.actorRepos.has(alertActorRepoKey(alert))
  }
  return (
    group.users.has(alert.user) ||
    (Boolean(alert.ip) && group.ips.has(alert.ip!)) ||
    (Boolean(alert.device) && group.devices.has(alert.device!))
  )
}

/**
 * Groups auth alerts that share a user, IP, or device (non-null) and GitHub alerts
 * that share actor + repo within 60 minutes of the group's most recent alert.
 */
export function correlateAlerts(alerts: Alert[], events: LogEvent[]): Incident[] {
  const eventById = new Map(events.map((e) => [e.id, e]))
  const eventTime = new Map(events.map((e) => [e.id, e.timestamp]))
  const enriched = alerts.map((a) => {
    if (a.repo || !isGitHubAlert(a)) return a
    const firstEv = eventById.get(a.eventIds[0])
    const repo = firstEv ? extractGitHubContext(firstEv).repo : undefined
    return repo ? { ...a, repo } : a
  })

  const sorted = [...enriched].sort(
    (a, b) => a.timestamp.localeCompare(b.timestamp) || a.ruleId.localeCompare(b.ruleId),
  )
  const groups: AlertGroup[] = []

  for (const alert of sorted) {
    const t = ts(alert.timestamp)
    const group = groups.find((g) => sharesEntity(g, alert) && Math.abs(t - g.lastAt) <= SIXTY_MIN)
    if (group) {
      group.alerts.push(alert)
      group.users.add(alert.user)
      if (alert.ip) group.ips.add(alert.ip)
      if (alert.device) group.devices.add(alert.device)
      if (alert.repo) group.repos.add(alert.repo)
      if (isGitHubAlert(alert)) group.actorRepos.add(alertActorRepoKey(alert))
      group.lastAt = Math.max(group.lastAt, t)
    } else {
      groups.push({
        isGitHub: isGitHubAlert(alert),
        alerts: [alert],
        users: new Set([alert.user]),
        ips: new Set(alert.ip ? [alert.ip] : []),
        devices: new Set(alert.device ? [alert.device] : []),
        repos: new Set(alert.repo ? [alert.repo] : []),
        actorRepos: new Set(isGitHubAlert(alert) ? [alertActorRepoKey(alert)] : []),
        lastAt: t,
      })
    }
  }

  return groups.map((g) => {
    const eventIds = [...new Set(g.alerts.flatMap((a) => a.eventIds))].sort((a, b) =>
      (eventTime.get(a) ?? "").localeCompare(eventTime.get(b) ?? ""),
    )
    const times = eventIds.map((id) => eventTime.get(id) ?? "").filter(Boolean)
    const first = g.alerts[0]
    return {
      id: `INC-${first.eventIds[0].replace(/^EVT-/, "")}`,
      title: incidentTitle(g.alerts),
      severity: maxSeverity(g.alerts.map((a) => a.severity)),
      confidence: incidentConfidence(g.alerts),
      status: "Open",
      alertIds: g.alerts.map((a) => a.id),
      eventIds,
      user: first.user,
      ips: [...g.ips],
      devices: [...g.devices],
      repos: g.repos.size ? [...g.repos] : undefined,
      startedAt: times[0] ?? first.timestamp,
      updatedAt: times[times.length - 1] ?? first.timestamp,
    }
  })
}
